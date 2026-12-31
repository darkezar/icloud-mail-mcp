"""Сборка ASGI-приложения: MCP по Streamable HTTP на /mcp, OAuth, страница входа."""

from __future__ import annotations

from typing import Any

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

from . import __version__
from .auth import ClientAuthMethodMiddleware, OwnerOAuthProvider, login_routes
from .config import OAUTH_SCOPE, Config
from .imap import MailClient
from .state import StateStore
from .tools import SERVER_INSTRUCTIONS, MailService, register_tools


class HostCheckMiddleware:
    """Отвечает 421 на запросы с чужим Host: защита от DNS rebinding для всех путей, не только /mcp."""

    def __init__(self, app: Any, allowed: set[str]) -> None:
        self.app = app
        self.allowed = {h.lower() for h in allowed}

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            host = dict(scope.get("headers") or []).get(b"host", b"").decode("latin-1").lower()
            if host not in self.allowed:
                await PlainTextResponse("misdirected request", status_code=421)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def allowed_hosts(cfg: Config) -> set[str]:
    return {cfg.public_host, f"127.0.0.1:{cfg.bind_port}", f"localhost:{cfg.bind_port}"}


def build_server(cfg: Config, store: StateStore, client: MailClient) -> tuple[MCPServer, OwnerOAuthProvider]:
    provider = OwnerOAuthProvider(cfg, store)
    auth = AuthSettings(
        issuer_url=cfg.public_url,
        resource_server_url=cfg.resource_url,
        client_registration_options=ClientRegistrationOptions(enabled=False, valid_scopes=[OAUTH_SCOPE]),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=[OAUTH_SCOPE],
        scopes_supported=[OAUTH_SCOPE],
        validate_token_resource=True,
    )
    server = MCPServer(
        name="icloud-mail",
        title="Почта iCloud",
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
        auth_server_provider=provider,
        auth=auth,
    )
    register_tools(server, MailService(cfg, client, store))
    for path, methods, handler in login_routes(provider):
        server.custom_route(path, methods, include_in_schema=False)(handler)

    async def healthz(request: Request) -> Response:
        return PlainTextResponse("ok")

    server.custom_route("/healthz", ["GET"], include_in_schema=False)(healthz)
    return server, provider


def build_app(cfg: Config, client: MailClient | None = None) -> Any:
    store = StateStore(cfg.state_dir)
    server, _ = build_server(cfg, store, client or MailClient(cfg))
    hosts = allowed_hosts(cfg)
    app = server.streamable_http_app(
        transport_security=TransportSecuritySettings(
            allowed_hosts=sorted(hosts),
            allowed_origins=[cfg.public_url, "https://claude.ai"],
        ),
        host=cfg.bind_host,
    )
    return HostCheckMiddleware(ClientAuthMethodMiddleware(app), hosts)
