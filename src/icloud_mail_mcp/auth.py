"""OAuth 2.1 только для владельца.

Сервер сам выступает сервером авторизации для одного заранее известного клиента — claude.ai
(«Your own OAuth client» в настройках custom connector). Динамической регистрации клиентов нет.
Вход подтверждает владелец: на странице /login он вводит свою парольную фразу, её scrypt-хеш
лежит в секретах службы. Токены случайные, на диске хранятся только их SHA-256.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import hmac
import html
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import OAUTH_SCOPE, Config
from .state import StateStore, token_hash

OWNER_SUBJECT = "owner"

# ---- парольная фраза владельца ----

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
MIN_PASSPHRASE_CHARS = 12


def hash_passphrase(passphrase: str) -> str:
    if len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"парольная фраза короче {MIN_PASSPHRASE_CHARS} символов")
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, maxmem=64 * 1024 * 1024, dklen=32
    )
    salt_b64, dk_b64 = base64.b64encode(salt).decode(), base64.b64encode(dk).decode()
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dk_b64}"


def verify_passphrase(passphrase: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=base64.b64decode(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            maxmem=64 * 1024 * 1024,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


# ---- способ аутентификации клиента на /token ----

# claude.ai может прислать секрет клиента в заголовке Basic или в теле формы. SDK проверяет секрет
# тем способом, что записан у клиента, поэтому способ выбирается по заголовку текущего запроса.
_basic_auth_in_request: contextvars.ContextVar[bool] = contextvars.ContextVar("basic_auth", default=False)


class ClientAuthMethodMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            auth = dict(scope.get("headers") or []).get(b"authorization", b"")
            token = _basic_auth_in_request.set(auth[:6].lower() == b"basic ")
            try:
                await self.app(scope, receive, send)
            finally:
                _basic_auth_in_request.reset(token)
            return
        await self.app(scope, receive, send)


# ---- провайдер ----


@dataclass
class _Pending:
    client_id: str
    params: AuthorizationParams
    created: float


LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
_PENDING_TTL = 10 * 60
_CODE_TTL = 5 * 60
_MAX_PENDING = 20
# Цепочка токенов живёт не дольше 90 дней от входа, как бы часто её ни обновляли.
FAMILY_MAX_AGE = 90 * 24 * 3600


class OwnerOAuthProvider:
    """Реализация OAuthAuthorizationServerProvider из MCP SDK для одного клиента и одного владельца."""

    def __init__(self, cfg: Config, store: StateStore) -> None:
        self.cfg = cfg
        self.store = store
        self._pending: dict[str, _Pending] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._used_codes: dict[str, str] = {}
        self._used_codes_at: dict[str, float] = {}
        # Один вход за раз: проверка блокировки, scrypt и запись неудачи идут под замком,
        # иначе параллельные запросы обходят лимит попыток и съедают память (scrypt — 32 МБ).
        self.login_lock = asyncio.Lock()

    # -- клиент --

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if not hmac.compare_digest(client_id.encode(), self.cfg.oauth_client_id.encode()):
            return None
        method = "client_secret_basic" if _basic_auth_in_request.get() else "client_secret_post"
        return OAuthClientInformationFull(
            client_id=self.cfg.oauth_client_id,
            client_secret=self.cfg.oauth_client_secret().reveal(),
            redirect_uris=list(self.cfg.redirect_uris),
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method=method,
            scope=OAUTH_SCOPE,
            client_name="Claude",
        )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        raise RegistrationError("invalid_client_metadata", "регистрация клиентов закрыта")

    # -- авторизация --

    def _resource_ok(self, resource: str | None) -> bool:
        if resource is None:
            return True
        return resource.rstrip("/") in (self.cfg.resource_url, self.cfg.public_url)

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not self._resource_ok(params.resource):
            raise AuthorizeError("invalid_target", "этот сервер выдаёт токены только для своего адреса")
        now = time.time()
        self._pending = {k: v for k, v in self._pending.items() if now - v.created < _PENDING_TTL}
        while len(self._pending) >= _MAX_PENDING:
            # Вытесняем самое старое ожидание: посторонний не должен закрывать вход владельцу.
            del self._pending[min(self._pending, key=lambda k: self._pending[k].created)]
        request_id = secrets.token_urlsafe(32)
        self._pending[request_id] = _Pending(client.client_id, params, now)
        return f"{self.cfg.public_url}/login?req={request_id}"

    def pending(self, request_id: str) -> _Pending | None:
        item = self._pending.get(request_id)
        if item is None or time.time() - item.created >= _PENDING_TTL:
            return None
        return item

    def approve(self, request_id: str) -> str | None:
        item = self._pending.pop(request_id, None)
        if item is None:
            return None
        code = secrets.token_urlsafe(32)
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > time.time()}
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=item.params.scopes or [OAUTH_SCOPE],
            expires_at=time.time() + _CODE_TTL,
            client_id=item.client_id,
            code_challenge=item.params.code_challenge,
            redirect_uri=item.params.redirect_uri,
            redirect_uri_provided_explicitly=item.params.redirect_uri_provided_explicitly,
            resource=self.cfg.resource_url,
            subject=OWNER_SUBJECT,
        )
        return construct_redirect_uri(str(item.params.redirect_uri), code=code, state=item.params.state)

    def deny(self, request_id: str) -> str | None:
        item = self._pending.pop(request_id, None)
        if item is None:
            return None
        return construct_redirect_uri(str(item.params.redirect_uri), error="access_denied", state=item.params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code = self._codes.get(authorization_code)
        if code is None:
            family = self._used_codes.get(authorization_code)
            if family is not None:
                self.store.update(lambda data: self._revoke_family(data, family))
            return None
        if code.client_id != client.client_id or code.expires_at <= time.time():
            return None
        return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        if self._codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "код уже использован")
        family = secrets.token_hex(8)
        now = time.time()
        self._used_codes = {k: v for k, v in self._used_codes.items() if self._used_codes_at.get(k, 0) > now - 3600}
        self._used_codes_at = {k: v for k, v in self._used_codes_at.items() if k in self._used_codes}
        self._used_codes[authorization_code.code] = family
        self._used_codes_at[authorization_code.code] = now
        return self._issue(
            client.client_id, authorization_code.scopes, family=family, family_expires=int(now) + FAMILY_MAX_AGE
        )

    # -- токены --

    def _issue(self, client_id: str, scopes: list[str], family: str, family_expires: int) -> OAuthToken:
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        now = int(time.time())
        record = {"client_id": client_id, "scopes": scopes, "family": family, "family_expires": family_expires}
        refresh_expires = min(now + self.cfg.refresh_token_ttl, family_expires)

        def save(data: dict[str, Any]) -> None:
            data["access"][token_hash(access)] = {**record, "expires_at": now + self.cfg.access_token_ttl}
            data["refresh"][token_hash(refresh)] = {**record, "expires_at": refresh_expires}

        self.store.update(save)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",  # noqa: S106 - тип токена, не секрет
            expires_in=self.cfg.access_token_ttl,
            refresh_token=refresh,
            scope=" ".join(scopes),
        )

    def _revoke_family(self, data: dict[str, Any], family: str) -> None:
        for section in ("access", "refresh"):
            for key in [k for k, v in data[section].items() if v.get("family") == family]:
                del data[section][key]

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        h = token_hash(refresh_token)
        now = time.time()

        def lookup(data: dict[str, Any]) -> RefreshToken | str | None:
            rec = data["refresh"].get(h)
            if rec is None:
                used = data["used_refresh"].get(h)
                return used["family"] if used else None
            if rec["client_id"] != client.client_id or rec["expires_at"] <= now:
                return None
            return RefreshToken(
                token=refresh_token,
                client_id=rec["client_id"],
                scopes=rec["scopes"],
                expires_at=rec["expires_at"],
                resource=self.cfg.resource_url,
                subject=OWNER_SUBJECT,
            )

        found = self.store.read(lookup)
        if isinstance(found, str):
            # Повторное предъявление уже обменянного токена: признак кражи. Отзываем всю цепочку.
            self.store.update(lambda data: self._revoke_family(data, found))
            return None
        return found

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        if scopes and not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "запрошены лишние права")
        h = token_hash(refresh_token.token)

        def rotate(data: dict[str, Any]) -> dict[str, Any] | None:
            rec = data["refresh"].pop(h, None)
            if rec is None:
                return None
            data["used_refresh"][h] = {"family": rec["family"], "expires_at": rec["expires_at"]}
            return rec

        rec = self.store.update(rotate)
        if rec is None or rec.get("family_expires", 0) <= time.time():
            raise TokenError("invalid_grant", "токен обновления недействителен")
        return self._issue(
            client.client_id,
            scopes or refresh_token.scopes,
            family=rec["family"],
            family_expires=int(rec["family_expires"]),
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        h = token_hash(token)
        now = time.time()
        rec = self.store.read(lambda data: data["access"].get(h))
        if rec is None or rec["expires_at"] <= now:
            return None
        return AccessToken(
            token=token,
            client_id=rec["client_id"],
            scopes=rec["scopes"],
            expires_at=rec["expires_at"],
            resource=self.cfg.resource_url,
            subject=OWNER_SUBJECT,
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        h = token_hash(token.token)

        def revoke(data: dict[str, Any]) -> None:
            rec = data["access"].get(h) or data["refresh"].get(h)
            if rec is not None:
                self._revoke_family(data, rec["family"])

        self.store.update(revoke)

    async def exchange_identity_assertion(self, client: Any, params: Any) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "не поддерживается")

    # -- ограничение попыток входа --

    def login_locked(self) -> bool:
        cutoff = time.time() - LOGIN_WINDOW_SECONDS
        return self.store.read(lambda d: sum(1 for t in d["login_failures"] if t > cutoff)) >= LOGIN_MAX_FAILURES

    def record_failure(self) -> None:
        self.store.update(lambda d: d["login_failures"].append(time.time()))

    def clear_failures(self) -> None:
        self.store.update(lambda d: d["login_failures"].clear())


# ---- страница входа ----

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}

_PAGE = """<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Доступ к почте</title>
<style>
body{{font-family:-apple-system,system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem;
color:#1d1d1f;background:#fff}}@media(prefers-color-scheme:dark){{body{{color:#f5f5f7;background:#1d1d1f}}}}
input[type=password]{{width:100%;padding:.6rem;font-size:1rem;box-sizing:border-box;margin:.5rem 0 1rem}}
button{{padding:.6rem 1.2rem;font-size:1rem;margin-right:.5rem}}.err{{color:#d70015}}small{{opacity:.7}}
</style></head><body>
<h1>Доступ к почте</h1>
{body}
</body></html>"""


def _page(body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(_PAGE.format(body=body), status_code=status, headers=_SECURITY_HEADERS)


def _form(provider: OwnerOAuthProvider, request_id: str, error: str = "") -> str:
    item = provider.pending(request_id)
    host = html.escape(urlsplit(str(item.params.redirect_uri)).netloc) if item else ""
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""<p><b>{host}</b> просит доступ к почте <b>{html.escape(provider.cfg.icloud_user)}</b>:
поиск и чтение писем, сохранение черновиков. Отправлять, удалять и перемещать письма он не сможет.</p>
{err}
<form method="post" action="/login">
<input type="hidden" name="req" value="{html.escape(request_id)}">
<label>Парольная фраза владельца<input type="password" name="passphrase" autocomplete="current-password"
autofocus required></label>
<button type="submit" name="action" value="allow">Разрешить</button>
<button type="submit" name="action" value="deny" formnovalidate>Отказать</button>
</form>
<p><small>Если вы не начинали подключение коннектора, закройте страницу.</small></p>"""


_MAX_LOGIN_BODY = 4096


async def _read_small_form(request: Request) -> dict[str, str] | None:
    """Тело формы не больше 4 КБ, читается потоком (chunked без Content-Length тоже ограничен)."""
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
        return None
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > _MAX_LOGIN_BODY:
            return None
    try:
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True, max_num_fields=5, strict_parsing=False)
    except (UnicodeDecodeError, ValueError):
        return None
    return dict(pairs)


def login_routes(provider: OwnerOAuthProvider) -> list[tuple[str, list[str], Any]]:
    expired = "<p>Ссылка входа устарела или уже использована. Начните подключение заново в Claude.</p>"

    async def login(request: Request) -> Response:
        if request.method == "GET":
            request_id = request.query_params.get("req", "")
            if not provider.pending(request_id):
                return _page(expired, 400)
            return _page(_form(provider, request_id))

        form = await _read_small_form(request)
        if form is None:
            return _page("<p>Неверный или слишком большой запрос.</p>", 413)
        request_id = form.get("req", "")
        if not provider.pending(request_id):
            return _page(expired, 400)
        if form.get("action") == "deny":
            target = provider.deny(request_id)
            if target is None:
                return _page(expired, 400)
            return RedirectResponse(target, status_code=303, headers=_SECURITY_HEADERS)
        passphrase = form.get("passphrase", "")[:1024]
        stored = provider.cfg.owner_passphrase_hash().reveal()
        async with provider.login_lock:
            # Всё под замком: блокировку и ожидание проверяем заново, после очереди.
            if provider.login_locked():
                return _page("<p>Слишком много неудачных попыток. Попробуйте через 15 минут.</p>", 429)
            if not provider.pending(request_id):
                return _page(expired, 400)
            ok = await asyncio.to_thread(verify_passphrase, passphrase, stored)
            if ok:
                provider.clear_failures()
                target = provider.approve(request_id)
            else:
                provider.record_failure()
        if not ok:
            await asyncio.sleep(1.0)
            return _page(_form(provider, request_id, "Неверная парольная фраза."), 401)
        if target is None:
            return _page(expired, 400)
        return RedirectResponse(target, status_code=303, headers=_SECURITY_HEADERS)

    return [("/login", ["GET", "POST"], login)]
