"""Настройки сервиса и чтение секретов.

Несекретные настройки приходят из переменных окружения (файл EnvironmentFile службы).
Секреты читаются только из каталога `$CREDENTIALS_DIRECTORY`, который systemd создаёт для
службы по `LoadCredential=`. Значения секретов нигде не печатаются: класс `Secret` прячет их
в `repr` и `str`.
"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

# Почтовый сервер Apple зашит в код: адрес нельзя переопределить окружением.
APPLE_IMAP_HOST = "imap.mail.me.com"
APPLE_IMAP_PORT = 993

# Куда claude.ai возвращает пользователя после входа (документация custom connectors).
CLAUDE_REDIRECT_URIS = ("https://claude.ai/api/mcp/auth_callback",)

OAUTH_SCOPE = "mail"

CRED_IMAP_PASSWORD = "imap-password"  # noqa: S105 - имя файла, не пароль
CRED_OAUTH_CLIENT_SECRET = "oauth-client-secret"  # noqa: S105
CRED_OWNER_PASSPHRASE_HASH = "owner-passphrase-hash"  # noqa: S105


class ConfigError(Exception):
    """Ошибка конфигурации; текст не содержит значений секретов."""


class Secret:
    """Строка-секрет, которую нельзя случайно напечатать."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__


def _read_credential(directory: Path | None, name: str) -> Secret:
    if directory is None:
        raise ConfigError("нет CREDENTIALS_DIRECTORY: служба запущена без LoadCredential")
    path = directory / name
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(f"секрет «{name}» не передан службе") from None
    except OSError as exc:
        raise ConfigError(f"секрет «{name}» не читается: {exc.strerror}") from None
    value = raw.strip()
    if not value:
        raise ConfigError(f"секрет «{name}» пуст")
    return Secret(value)


@dataclass(frozen=True)
class Config:
    icloud_user: str
    public_url: str
    oauth_client_id: str
    state_dir: Path
    credentials_dir: Path | None
    bind_host: str = "127.0.0.1"
    bind_port: int = 8140
    imap_host: str = APPLE_IMAP_HOST
    imap_port: int = APPLE_IMAP_PORT
    imap_timeout: float = 30.0
    imap_ssl_context: ssl.SSLContext | None = field(default=None, compare=False)
    redirect_uris: tuple[str, ...] = CLAUDE_REDIRECT_URIS
    access_token_ttl: int = 3600
    refresh_token_ttl: int = 30 * 24 * 3600
    max_message_bytes: int = 40 * 1024 * 1024

    @property
    def resource_url(self) -> str:
        """Адрес MCP-ресурса: на него выдаются токены (RFC 8707, RFC 9728)."""
        return self.public_url + "/mcp"

    @property
    def public_host(self) -> str:
        return urlsplit(self.public_url).netloc

    def ssl_context(self) -> ssl.SSLContext:
        if self.imap_ssl_context is not None:
            return self.imap_ssl_context
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def imap_password(self) -> Secret:
        return _read_credential(self.credentials_dir, CRED_IMAP_PASSWORD)

    def oauth_client_secret(self) -> Secret:
        return _read_credential(self.credentials_dir, CRED_OAUTH_CLIENT_SECRET)

    def owner_passphrase_hash(self) -> Secret:
        return _read_credential(self.credentials_dir, CRED_OWNER_PASSPHRASE_HASH)


def _require(env: dict[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"не задана переменная {name}")
    return value


def load_config(env: dict[str, str] | None = None) -> Config:
    """Собирает настройки из окружения. Адрес IMAP-сервера отсюда не меняется."""
    env = dict(os.environ if env is None else env)
    public_url = _require(env, "ICLOUD_MAIL_PUBLIC_URL").rstrip("/")
    parts = urlsplit(public_url)
    if parts.scheme != "https" or not parts.netloc or parts.path or parts.query or parts.fragment:
        raise ConfigError("ICLOUD_MAIL_PUBLIC_URL должен быть вида https://host без пути")
    user = _require(env, "ICLOUD_MAIL_USER")
    if "@" not in user:
        raise ConfigError("ICLOUD_MAIL_USER должен быть адресом почты")
    state_dir = env.get("STATE_DIRECTORY") or env.get("ICLOUD_MAIL_STATE_DIR")
    if not state_dir:
        raise ConfigError("нет STATE_DIRECTORY (StateDirectory= в службе)")
    creds = env.get("CREDENTIALS_DIRECTORY")
    try:
        port = int(env.get("ICLOUD_MAIL_PORT", "8140"))
    except ValueError:
        raise ConfigError("ICLOUD_MAIL_PORT должен быть числом") from None
    return Config(
        icloud_user=user,
        public_url=public_url,
        oauth_client_id=_require(env, "ICLOUD_MAIL_OAUTH_CLIENT_ID"),
        state_dir=Path(state_dir.split(":")[0]),
        credentials_dir=Path(creds) if creds else None,
        bind_port=port,
    )
