"""Разбор писем: заголовки, текст, список вложений.

Письма бывают в любых кодировках и часто с ошибками в разметке MIME. Разбор никогда не падает
на содержимом письма: что не удалось раскодировать строго, раскодируется с заменой символов.
Содержимое вложений не возвращается, только их описание.
"""

from __future__ import annotations

import codecs
import email
import email.policy
import email.utils
from email.header import Header, decode_header
from email.message import Message
from typing import Any

from .html_text import html_to_text

# Запасные кодировки, если в письме кодировка не указана или указана неверно.
# cp1251 декодирует почти любые байты, поэтому она последняя перед заменой символов.
_FALLBACK_CHARSETS = ("utf-8", "cp1251")
_BOGUS_CHARSETS = {"", "unknown-8bit", "x-unknown", "unknown", "default"}


def _known_codec(name: str | None) -> str | None:
    if not name:
        return None
    name = name.strip().strip('"').lower()
    if name in _BOGUS_CHARSETS:
        return None
    try:
        return codecs.lookup(name).name
    except LookupError:
        return None


def decode_bytes(data: bytes, declared: str | None) -> str:
    """Раскодировать байты: объявленная кодировка, затем utf-8, cp1251, затем с заменой."""
    tried: list[str] = []
    first = _known_codec(declared)
    if first:
        tried.append(first)
    for cs in _FALLBACK_CHARSETS:
        if cs not in tried:
            tried.append(cs)
    for cs in tried:
        try:
            return data.decode(cs)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode(first or "utf-8", errors="replace")


def decode_header_value(value: Any) -> str:
    """Заголовок в строку: RFC 2047, неверные кодировки, сырые 8-битные байты."""
    if value is None:
        return ""
    if isinstance(value, Header):
        # compat32 отдаёт Header, когда в заголовке сырые 8-битные байты без RFC 2047.
        try:
            text = "".join(
                decode_bytes(c, str(cs) if cs else None) if isinstance(c, bytes) else c
                for c, cs in decode_header(value)
            )
        except Exception:  # noqa: BLE001
            text = str(value)
    else:
        text = str(value)
    if "=?" in text:
        try:
            out = []
            for chunk, cs in decode_header(text):
                out.append(decode_bytes(chunk, cs) if isinstance(chunk, bytes) else chunk)
            text = "".join(out)
        except Exception:  # noqa: BLE001 - заголовок от чужого сервера, разбор не должен падать
            pass
    return " ".join(text.split())


def parse_addresses(value: Any) -> list[dict[str, str]]:
    text = decode_header_value(value)
    if not text:
        return []
    result = []
    for name, addr in email.utils.getaddresses([text]):
        if not name and not addr:
            continue
        item = {"email": addr}
        if name:
            item["name"] = name
        result.append(item)
    return result


def parse_date(value: Any) -> str | None:
    if not value:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(str(value))
    except (TypeError, ValueError, IndexError):
        return None
    return dt.isoformat() if dt else None


def message_from_bytes(raw: bytes) -> Message:
    """compat32 надёжнее default на битых письмах; заголовки декодируем сами."""
    return email.message_from_bytes(raw, policy=email.policy.compat32)


def summary_headers(msg: Message) -> dict[str, Any]:
    return {
        "from": parse_addresses(msg.get("From")),
        "to": parse_addresses(msg.get("To")),
        "cc": parse_addresses(msg.get("Cc")),
        "subject": decode_header_value(msg.get("Subject")),
        "date": parse_date(msg.get("Date")),
    }


def _part_text(part: Message) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        payload = None
    if payload is None:
        inner = part.get_payload()
        return inner if isinstance(inner, str) else ""
    if not isinstance(payload, bytes):
        return str(payload)
    return decode_bytes(payload, part.get_content_charset())


def _filename(part: Message) -> str | None:
    try:
        name = part.get_filename()
    except Exception:  # noqa: BLE001
        name = None
    if name is None:
        # Некоторые клиенты пишут имя только в Content-Type: name=...
        raw = part.get_param("name")
        name = email.utils.collapse_rfc2231_value(raw) if raw else None
    if not name:
        return None
    return decode_header_value(name)


def _disposition(part: Message) -> str | None:
    value = part.get("Content-Disposition")
    if not value:
        return None
    return str(value).split(";", 1)[0].strip().lower() or None


def _payload_size(part: Message) -> int:
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        return 0
    return len(payload) if isinstance(payload, bytes) else 0


class _Collector:
    def __init__(self) -> None:
        self.plain: list[str] = []
        self.html: list[str] = []
        self.attachments: list[dict[str, Any]] = []

    def walk(self, part: Message, depth: int = 0) -> None:
        if depth > 50:  # защита от искусственно глубокой вложенности
            return
        ctype = part.get_content_type()
        if ctype == "message/rfc822":
            self._attached_message(part)
            return
        if part.is_multipart():
            subparts = part.get_payload()
            if isinstance(subparts, list):
                for sub in subparts:
                    if isinstance(sub, Message):
                        self.walk(sub, depth + 1)
            return
        filename = _filename(part)
        disposition = _disposition(part)
        if ctype in ("text/plain", "text/html") and disposition != "attachment" and filename is None:
            (self.plain if ctype == "text/plain" else self.html).append(_part_text(part))
            return
        self.attachments.append(
            {
                "filename": filename or "(без имени)",
                "content_type": ctype,
                "size_bytes": _payload_size(part),
                "disposition": disposition or ("inline" if part.get("Content-ID") else "attachment"),
            }
        )

    def _attached_message(self, part: Message) -> None:
        inner = part.get_payload()
        inner_msg = inner[0] if isinstance(inner, list) and inner and isinstance(inner[0], Message) else None
        subject = decode_header_value(inner_msg.get("Subject")) if inner_msg is not None else ""
        try:
            size = len(inner_msg.as_bytes()) if inner_msg is not None else 0
        except Exception:  # noqa: BLE001
            size = 0
        self.attachments.append(
            {
                "filename": _filename(part) or (subject + ".eml" if subject else "message.eml"),
                "content_type": "message/rfc822",
                "size_bytes": size,
                "disposition": _disposition(part) or "attachment",
                "note": "вложенное письмо",
            }
        )


def parse_full_message(raw: bytes, max_chars: int) -> dict[str, Any]:
    """Полный разбор письма для read_message. Текст обрезается до `max_chars` символов."""
    msg = message_from_bytes(raw)
    collector = _Collector()
    try:
        collector.walk(msg)
    except Exception:  # noqa: BLE001 - на совсем битой структуре вернём хотя бы заголовки
        if not msg.is_multipart():
            collector.plain.append(_part_text(msg))
    plain = "\n\n".join(t.strip() for t in collector.plain if t.strip())
    html_raw = "\n".join(collector.html)
    if plain:
        body, body_format = plain, "text/plain"
    elif html_raw.strip():
        body, body_format = html_to_text(html_raw), "text/html, переведён в текст"
    else:
        body, body_format = "", "нет текста"
    total = len(body)
    truncated = total > max_chars
    result = summary_headers(msg)
    result.update(
        {
            "reply_to": parse_addresses(msg.get("Reply-To")),
            "message_id_header": decode_header_value(msg.get("Message-ID")) or None,
            "body_format": body_format,
            "html_version_available": bool(html_raw.strip()) and bool(plain),
            "body": body[:max_chars] if truncated else body,
            "body_truncated": truncated,
            "body_total_chars": total,
            "attachments": collector.attachments,
        }
    )
    return result


def reply_headers(raw_headers: bytes) -> dict[str, str]:
    """Заголовки исходного письма, нужные для ответа: Message-ID, References, тема, адресат."""
    msg = message_from_bytes(raw_headers)
    sender = parse_addresses(msg.get("From"))
    reply_to = parse_addresses(msg.get("Reply-To")) or sender
    return {
        "from": sender[0]["email"] if sender else "",
        "message_id": " ".join(str(msg.get("Message-ID", "")).split()),
        "references": " ".join(str(msg.get("References", "")).split()),
        "subject": decode_header_value(msg.get("Subject")),
        "reply_to": reply_to[0]["email"] if reply_to else "",
    }
