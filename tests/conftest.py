from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from icloud_mail_mcp import imap_utf7
from icloud_mail_mcp.auth import hash_passphrase
from icloud_mail_mcp.config import Config

from . import samples
from .fake_imap import FakeImapServer

USER = "owner@icloud.com"
APP_PASSWORD = "abcd-efgh-ijkl-mnop"  # выдуманный, только для поддельного сервера
CLIENT_ID = "claude-test-client"
CLIENT_SECRET = "test-client-secret-0123456789abcdef"
PASSPHRASE = "правильная лошадь батарейка"
PUBLIC_URL = "https://mail.example.ts.net"


@pytest.fixture(scope="session")
def tls(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Самоподписанный сертификат для 127.0.0.1: контекст сервера и доверяющий ему контекст клиента."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    d = tmp_path_factory.mktemp("tls")
    cert_path, key_path = d / "cert.pem", d / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_path, key_path)
    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    return server_ctx, client_ctx


@pytest.fixture(scope="session")
def passphrase_hash() -> str:
    return hash_passphrase(PASSPHRASE)


def populate(server: FakeImapServer) -> None:
    inbox = server.mailbox("INBOX", uidvalidity=555)
    when = dt.datetime.now(dt.UTC)
    inbox.add(samples.cp1251_plain(), when=when - dt.timedelta(days=10))
    inbox.add(samples.koi8_qp(), {"\\Seen"}, when=when - dt.timedelta(days=5))
    inbox.add(samples.html_only(), when=when - dt.timedelta(days=1))
    inbox.add(samples.alternative_with_attachments(), when=when - dt.timedelta(hours=5))
    inbox.add(samples.raw_8bit_no_charset(), when=when - dt.timedelta(hours=3))
    inbox.add(samples.bogus_charset(), when=when - dt.timedelta(hours=2))
    inbox.add(samples.injection(), when=when - dt.timedelta(hours=1))
    server.mailbox("Drafts", ("\\HasNoChildren", "\\Drafts"), uidvalidity=777)
    server.mailbox("Sent Messages", ("\\HasNoChildren", "\\Sent"), uidvalidity=778)
    work = server.mailbox(imap_utf7.encode("Работа"), uidvalidity=900)
    work.add(samples.simple("Отчёт за квартал", "chief@example.com", "Квартальный отчёт готов"), when=when)
    server.mailbox("Archive", ("\\HasChildren", "\\Noselect"))


@pytest.fixture
def fake(tls: tuple[ssl.SSLContext, ssl.SSLContext]) -> Iterator[FakeImapServer]:
    server = FakeImapServer(USER, APP_PASSWORD, tls[0])
    populate(server)
    server.port = server.start()  # type: ignore[attr-defined]
    yield server
    server.stop()


def write_credentials(directory: Path, passphrase_hash: str, password: str = APP_PASSWORD) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "imap-password").write_text(password + "\n")
    (directory / "oauth-client-secret").write_text(CLIENT_SECRET)
    (directory / "owner-passphrase-hash").write_text(passphrase_hash)
    return directory


@pytest.fixture
def cfg(
    tmp_path: Path, fake: FakeImapServer, tls: tuple[ssl.SSLContext, ssl.SSLContext], passphrase_hash: str
) -> Config:
    return Config(
        icloud_user=USER,
        public_url=PUBLIC_URL,
        oauth_client_id=CLIENT_ID,
        state_dir=tmp_path / "state",
        credentials_dir=write_credentials(tmp_path / "creds", passphrase_hash),
        imap_host="127.0.0.1",
        imap_port=fake.port,  # type: ignore[attr-defined]
        imap_timeout=5.0,
        imap_ssl_context=tls[1],
    )


FORBIDDEN = {
    "SELECT",
    "STORE",
    "UID STORE",
    "UID COPY",
    "UID MOVE",
    "COPY",
    "MOVE",
    "EXPUNGE",
    "UID EXPUNGE",
    "DELETE",
    "CREATE",
    "RENAME",
}


def assert_no_writes(server: FakeImapServer) -> None:
    cmds = set(server.commands())
    assert not cmds & FORBIDDEN, cmds & FORBIDDEN
    for box in server.mailboxes.values():
        for m in box.messages:
            if box.name == "INBOX" and m.uid != 2:
                assert "\\Seen" not in m.flags, (box.name, m.uid)
