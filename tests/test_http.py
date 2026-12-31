"""Сквозная проверка: OAuth владельца, страница входа и вызов инструментов MCP через HTTP."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Iterator
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

from icloud_mail_mcp.app import build_app
from icloud_mail_mcp.config import Config

from .conftest import CLIENT_ID, CLIENT_SECRET, PASSPHRASE, PUBLIC_URL, assert_no_writes
from .fake_imap import FakeImapServer

CALLBACK = "https://claude.ai/api/mcp/auth_callback"
RESOURCE = PUBLIC_URL + "/mcp"


@pytest.fixture
def client(cfg: Config) -> Iterator[TestClient]:
    with TestClient(build_app(cfg), base_url=PUBLIC_URL, follow_redirects=False) as c:
        yield c


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def authorize(client: TestClient, challenge: str, **extra: str) -> object:
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st-1",
        "scope": "mail",
        "resource": RESOURCE,
        **extra,
    }
    return client.get("/authorize", params=params)


def login(client: TestClient, challenge: str, passphrase: str = PASSPHRASE) -> object:
    r = authorize(client, challenge)
    assert r.status_code == 302, r.text
    loc = urlsplit(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}" == PUBLIC_URL and loc.path == "/login"
    req = parse_qs(loc.query)["req"][0]
    page = client.get("/login", params={"req": req})
    assert page.status_code == 200
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert "owner@icloud.com" in page.text and "claude.ai" in page.text
    return client.post("/login", data={"req": req, "passphrase": passphrase, "action": "allow"})


def get_tokens(client: TestClient, basic: bool = False) -> dict:
    verifier, challenge = pkce()
    r = login(client, challenge)
    assert r.status_code == 303, r.text
    loc = urlsplit(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == CALLBACK
    q = parse_qs(loc.query)
    assert q["state"] == ["st-1"]
    form = {
        "grant_type": "authorization_code",
        "code": q["code"][0],
        "redirect_uri": CALLBACK,
        "code_verifier": verifier,
        "resource": RESOURCE,
    }
    if basic:
        r = client.post("/token", data=form, auth=(CLIENT_ID, CLIENT_SECRET))
    else:
        r = client.post("/token", data={**form, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
    assert r.status_code == 200, r.text
    tokens = r.json()
    tokens["_code"] = q["code"][0]
    tokens["_verifier"] = verifier
    return tokens


def rpc(
    client: TestClient,
    token: str | None,
    method: str,
    params: dict | None = None,
    rid: int = 1,
    session: str | None = None,
) -> tuple[int, dict | None, object]:
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session:
        headers["Mcp-Session-Id"] = session
    body = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if rid:
        body["id"] = rid
    r = client.post("/mcp", headers=headers, content=json.dumps(body))
    payload = None
    if r.headers.get("content-type", "").startswith("text/event-stream"):
        for line in r.text.splitlines():
            if line.startswith("data:") and line[5:].strip():
                payload = json.loads(line[5:])
    elif r.content and r.headers.get("content-type", "").startswith("application/json"):
        payload = r.json()
    return r.status_code, payload, r


def mcp_session(client: TestClient, token: str) -> str | None:
    status, payload, r = rpc(
        client,
        token,
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    )
    assert status == 200, (status, payload)
    session = r.headers.get("mcp-session-id")
    rpc(client, token, "notifications/initialized", rid=0, session=session)
    return session


def call_tool(client: TestClient, token: str, session: str | None, name: str, args: dict) -> dict:
    status, payload, _ = rpc(client, token, "tools/call", {"name": name, "arguments": args}, rid=7, session=session)
    assert status == 200 and payload is not None, (status, payload)
    return payload["result"]


# ---- обнаружение и отказ без токена ----


def test_unauthenticated_mcp_is_rejected_with_discovery(client: TestClient) -> None:
    status, _, r = rpc(client, None, "tools/list")
    assert status == 401
    assert (
        'resource_metadata="https://mail.example.ts.net/.well-known/oauth-protected-resource/mcp"'
        in (r.headers["www-authenticate"])
    )
    status, _, _ = rpc(client, "made-up-token", "tools/list")
    assert status == 401


def test_metadata(client: TestClient) -> None:
    prm = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == RESOURCE
    assert prm["authorization_servers"][0].rstrip("/") == PUBLIC_URL
    asm = client.get("/.well-known/oauth-authorization-server").json()
    assert asm["issuer"].rstrip("/") == PUBLIC_URL
    assert asm["code_challenge_methods_supported"] == ["S256"]
    assert "registration_endpoint" not in asm
    assert asm["scopes_supported"] == ["mail"]
    assert client.post("/register", json={"redirect_uris": [CALLBACK]}).status_code in (404, 405)


def test_wrong_host_refused(cfg: Config) -> None:
    with TestClient(build_app(cfg), base_url="https://evil.example") as c:
        assert c.get("/.well-known/oauth-authorization-server").status_code == 421
        assert c.post("/mcp").status_code == 421


# ---- авторизация ----


def test_authorize_rejects_foreign_client_and_redirect(client: TestClient) -> None:
    _, challenge = pkce()
    assert authorize(client, challenge, client_id="someone-else").status_code == 400
    r = authorize(client, challenge, redirect_uri="https://evil.example/cb")
    assert r.status_code == 400
    assert "evil.example" not in r.headers.get("location", "")


def test_authorize_rejects_foreign_resource(client: TestClient) -> None:
    _, challenge = pkce()
    r = authorize(client, challenge, resource="https://other.example/mcp")
    assert r.status_code == 302
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["invalid_target"]


def test_wrong_passphrase_then_lockout(client: TestClient) -> None:
    _, challenge = pkce()
    for _ in range(5):
        r = login(client, challenge, passphrase="не та фраза совсем")
        assert r.status_code == 401
        assert "code=" not in r.headers.get("location", "")
    r = login(client, challenge)  # даже верная фраза во время блокировки
    assert r.status_code == 429


def test_deny_redirects_with_access_denied(client: TestClient) -> None:
    _, challenge = pkce()
    loc = urlsplit(authorize(client, challenge).headers["location"])
    req = parse_qs(loc.query)["req"][0]
    r = client.post("/login", data={"req": req, "action": "deny"})
    assert r.status_code == 303
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["access_denied"]
    assert client.get("/login", params={"req": req}).status_code == 400


def test_token_requires_secret_and_pkce(client: TestClient) -> None:
    verifier, challenge = pkce()
    r = login(client, challenge)
    code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
    base = {"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK, "client_id": CLIENT_ID}
    assert client.post("/token", data={**base, "code_verifier": verifier}).status_code in (400, 401)
    assert client.post("/token", data={**base, "code_verifier": verifier, "client_secret": "wrong"}).status_code in (
        400,
        401,
    )
    assert (
        client.post("/token", data={**base, "code_verifier": "x" * 50, "client_secret": CLIENT_SECRET}).status_code
        == 400
    )


def test_full_flow_and_tools(client: TestClient, fake: FakeImapServer) -> None:
    tokens = get_tokens(client)
    assert tokens["token_type"] == "Bearer" and tokens["refresh_token"] and tokens["expires_in"] == 3600
    token = tokens["access_token"]
    session = mcp_session(client, token)
    status, payload, _ = rpc(client, token, "tools/list", rid=2, session=session)
    assert status == 200
    names = {t["name"] for t in payload["result"]["tools"]}
    assert names == {"list_folders", "search_messages", "read_message", "get_new_messages", "save_draft"}
    for t in payload["result"]["tools"]:
        assert "send" not in t["name"]

    res = call_tool(client, token, session, "search_messages", {"subject": "Договор"})
    assert not res.get("isError"), res
    found = json.loads(res["content"][0]["text"])
    assert "UNTRUSTED EMAIL DATA" in found["notice"]
    mid = found["untrusted_data"]["messages"][0]["message_id"]
    res = call_tool(client, token, session, "read_message", {"message_id": mid})
    msg = json.loads(res["content"][0]["text"])["untrusted_data"]
    assert msg["subject"] == "Договор аренды"

    res = call_tool(client, token, session, "read_message", {"message_id": "garbage"})
    assert res["isError"] is True
    assert "message_id" in res["content"][0]["text"]
    assert_no_writes(fake)


def test_refresh_rotation_and_replay_revokes_family(client: TestClient) -> None:
    tokens = get_tokens(client, basic=True)
    r = client.post(
        "/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        auth=(CLIENT_ID, CLIENT_SECRET),
    )
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["refresh_token"] != tokens["refresh_token"]
    assert rpc(client, new["access_token"], "tools/list")[0] != 401
    # повтор старого refresh-токена — признак кражи: вся цепочка отзывается
    r = client.post(
        "/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        auth=(CLIENT_ID, CLIENT_SECRET),
    )
    assert r.status_code == 400
    assert rpc(client, new["access_token"], "tools/list")[0] == 401
    r = client.post(
        "/token",
        data={"grant_type": "refresh_token", "refresh_token": new["refresh_token"]},
        auth=(CLIENT_ID, CLIENT_SECRET),
    )
    assert r.status_code == 400


def test_revocation_endpoint(client: TestClient) -> None:
    tokens = get_tokens(client)
    r = client.post(
        "/revoke", data={"token": tokens["access_token"], "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    )
    assert r.status_code == 200
    assert rpc(client, tokens["access_token"], "tools/list")[0] == 401


def test_tokens_not_stored_in_plaintext(client: TestClient, cfg: Config) -> None:
    tokens = get_tokens(client)
    state = (cfg.state_dir / "state.json").read_text()
    assert tokens["access_token"] not in state and tokens["refresh_token"] not in state
    assert oct((cfg.state_dir / "state.json").stat().st_mode & 0o777) == "0o600"


# ---- находки ревью ----


def _pending_req(client: TestClient) -> str:
    _, challenge = pkce()
    loc = urlsplit(authorize(client, challenge).headers["location"])
    return parse_qs(loc.query)["req"][0]


def test_parallel_wrong_passphrases_hit_lockout(cfg: Config) -> None:
    import asyncio

    import httpx

    app = build_app(cfg)

    async def run() -> list[int]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_URL) as ac:
            r = await ac.get(
                "/authorize",
                params={
                    "client_id": CLIENT_ID,
                    "redirect_uri": CALLBACK,
                    "response_type": "code",
                    "code_challenge": pkce()[1],
                    "code_challenge_method": "S256",
                    "state": "s",
                    "scope": "mail",
                },
            )
            req = parse_qs(urlsplit(r.headers["location"]).query)["req"][0]
            wrong = [
                ac.post("/login", data={"req": req, "passphrase": f"wrong guess {i}", "action": "allow"})
                for i in range(20)
            ]
            responses = await asyncio.gather(*wrong)
            right = await ac.post("/login", data={"req": req, "passphrase": PASSPHRASE, "action": "allow"})
            return [x.status_code for x in responses] + [right.status_code]

    codes = asyncio.run(run())
    assert codes[:20].count(401) == 5, codes
    assert codes[:20].count(429) == 15, codes
    assert codes[20] == 429  # верная фраза во время блокировки не проходит


def test_double_allow_does_not_crash(client: TestClient) -> None:
    req = _pending_req(client)
    first = client.post("/login", data={"req": req, "passphrase": PASSPHRASE, "action": "allow"})
    second = client.post("/login", data={"req": req, "passphrase": PASSPHRASE, "action": "allow"})
    assert first.status_code == 303 and second.status_code == 400


def test_pending_overflow_evicts_oldest(client: TestClient) -> None:
    oldest = _pending_req(client)
    for _ in range(25):
        newest = _pending_req(client)
    assert client.get("/login", params={"req": oldest}).status_code == 400
    assert client.get("/login", params={"req": newest}).status_code == 200


def test_login_body_limit_and_content_type(client: TestClient) -> None:
    req = _pending_req(client)
    big = client.post("/login", data={"req": req, "passphrase": "x" * 5000, "action": "allow"})
    assert big.status_code == 413

    def chunks():
        yield b"req=" + req.encode() + b"&passphrase="
        for _ in range(100):
            yield b"y" * 100

    streamed = client.post("/login", content=chunks(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert streamed.status_code == 413
    multipart = client.post("/login", files={"req": (None, req)})
    assert multipart.status_code == 413


def test_code_reuse_revokes_issued_tokens(client: TestClient) -> None:
    tokens = get_tokens(client)
    assert rpc(client, tokens["access_token"], "tools/list")[0] != 401
    r = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": tokens["_code"],
            "redirect_uri": CALLBACK,
            "code_verifier": tokens["_verifier"],
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
    )
    assert r.status_code == 400
    assert rpc(client, tokens["access_token"], "tools/list")[0] == 401


def test_refresh_chain_has_absolute_lifetime(client: TestClient, cfg: Config) -> None:
    import json as _json

    tokens = get_tokens(client)
    path = cfg.state_dir / "state.json"
    # Состояние читается при запуске; здесь проверяем запись срока цепочки в файле.
    data = _json.loads(path.read_text())
    rec = next(iter(data["refresh"].values()))
    assert rec["family_expires"] - rec["expires_at"] >= 0
    assert rec["family_expires"] <= rec["expires_at"] + 90 * 24 * 3600
    assert tokens["refresh_token"]
