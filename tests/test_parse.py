from icloud_mail_mcp.parse import decode_bytes, parse_full_message

from . import samples


def test_cp1251_base64_subject_and_body() -> None:
    m = parse_full_message(samples.cp1251_plain(), 10_000)
    assert m["subject"] == "Счёт за декабрь"
    assert m["from"] == [{"email": "ivan@example.ru", "name": "Иван Петров"}]
    assert "сумма 1500 рублей" in m["body"]
    assert m["body_format"] == "text/plain"
    assert m["attachments"] == []


def test_koi8_quoted_printable() -> None:
    m = parse_full_message(samples.koi8_qp(), 10_000)
    assert m["subject"] == "Встреча"
    assert "Привет из КОИ-8" in m["body"]


def test_html_only_converted_without_scripts_or_trackers() -> None:
    m = parse_full_message(samples.html_only(), 10_000)
    assert m["subject"] == "Ваш заказ отправлен"
    assert "Ваш заказ № 42 отправлен." in m["body"]
    assert "Отследить (https://shop.example/track/42)" in m["body"]
    assert "steal" not in m["body"] and "color:red" not in m["body"]
    assert "tracker.example" not in m["body"]
    assert m["body_format"].startswith("text/html")


def test_alternative_prefers_plain_and_lists_attachments() -> None:
    m = parse_full_message(samples.alternative_with_attachments(), 10_000)
    assert m["body"] == "Договор во вложении. Подпишите, пожалуйста."
    assert m["html_version_available"] is True
    assert [a["email"] for a in m["to"]] == ["owner@icloud.com", "second@example.com"]
    assert m["reply_to"] == [{"email": "contracts@example.com"}]
    names = [(a["filename"], a["content_type"], a["disposition"]) for a in m["attachments"]]
    assert names == [
        ("договор.pdf", "application/pdf", "attachment"),
        ("logo.png", "image/png", "inline"),
        ("Forwarded thing.eml", "message/rfc822", "attachment"),
    ]
    assert m["attachments"][0]["size_bytes"] == len(b"%PDF-1.4 fake" * 10)
    # содержимое вложений не отдаётся
    assert "PDF-1.4" not in str(m)


def test_raw_8bit_headers_and_body_without_charset() -> None:
    m = parse_full_message(samples.raw_8bit_no_charset(), 10_000)
    assert m["subject"] == "Без кодировки"
    assert m["from"][0]["name"] == "Анна"
    assert m["body"] == "Текст без charset"


def test_unknown_charset_falls_back() -> None:
    m = parse_full_message(samples.bogus_charset(), 10_000)
    assert m["body"] == "Юникод в неизвестной кодировке"


def test_truncation() -> None:
    raw = samples.simple("long", body="я" * 5000)
    m = parse_full_message(raw, 1000)
    assert len(m["body"]) == 1000
    assert m["body_truncated"] is True
    assert m["body_total_chars"] == 5000


def test_garbage_never_raises() -> None:
    for raw in (
        b"",
        b"\x00\xff\xfe",
        b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n--x--",
        b"Subject: =?bad?Q?=ZZ?=\r\n\r\nbody",
    ):
        assert isinstance(parse_full_message(raw, 1000), dict)


def test_decode_bytes_order() -> None:
    assert decode_bytes("привет".encode("koi8-r"), "koi8-r") == "привет"
    assert decode_bytes("привет".encode(), None) == "привет"
    assert decode_bytes("привет".encode("cp1251"), None) == "привет"
    assert decode_bytes("привет".encode(), "us-ascii") == "привет"
