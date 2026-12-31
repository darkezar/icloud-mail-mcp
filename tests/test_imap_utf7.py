import pytest

from icloud_mail_mcp.imap_utf7 import decode, encode


def test_ascii_passthrough() -> None:
    assert encode("INBOX") == "INBOX"
    assert decode("INBOX") == "INBOX"
    assert encode("Sent Messages") == "Sent Messages"


def test_ampersand() -> None:
    assert encode("&") == "&-"
    assert decode("&-") == "&"
    assert encode("A&B") == "A&-B"
    assert decode("A&-B") == "A&B"


@pytest.mark.parametrize(
    "plain,encoded",
    [
        ("Входящие", "&BBIERQQ+BDQETwRJBDgENQ-"),
        ("Отправленные", "&BB4EQgQ,BEAEMAQyBDsENQQ9BD0ESwQ1-"),
        ("Работа/Счета 2026", "&BCAEMAQxBD4EQgQw-/&BCEERwQ1BEIEMA- 2026"),
        ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
        ("Письма 📬", "&BB8EOARBBEwEPAQw- &2D3c7A-"),
    ],
)
def test_known_values(plain: str, encoded: str) -> None:
    assert encode(plain) == encoded
    assert decode(encoded) == plain


def test_empty() -> None:
    assert encode("") == ""
    assert decode("") == ""


@pytest.mark.parametrize("s", ["Test & Тест & テスト", "a\u00e9b", "&&&", "📬📬", "Ёлка-2026"])
def test_roundtrip(s: str) -> None:
    assert decode(encode(s)) == s


@pytest.mark.parametrize("s", ["&BBIE", "&BB*E-", "&B-", "&2D3-", "Вход", "&2D0-"])
def test_decode_rejects_malformed(s: str) -> None:
    with pytest.raises(ValueError, match="invalid modified UTF-7"):
        decode(s)
