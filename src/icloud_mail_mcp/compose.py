"""Сборка исходящего письма.

Используется черновиками сейчас и будет использоваться отправкой позже: инструмент отправки
должен собирать письмо этой же функцией, а не своей, чтобы проверки адресов и заголовков были
одни. Сама отправка (SMTP smtp.mail.me.com:587) сюда не входит — см. docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import email.policy
import email.utils
import re
from dataclasses import dataclass
from email.message import EmailMessage

MAX_RECIPIENTS = 50
MAX_BODY_CHARS = 200_000
MAX_SUBJECT_CHARS = 998

_ADDR_RE = re.compile(r"^[^@\s<>\"(),;:\\\[\]]+@[^@\s<>\"(),;:\\\[\]]+\.[^@\s<>\"(),;:\\\[\]]+$")


class ComposeError(ValueError):
    """Неверные поля письма; текст можно показать пользователю."""


@dataclass(frozen=True)
class ReplyContext:
    message_id: str
    references: str
    subject: str


def _no_newlines(field: str, value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ComposeError(f"в поле «{field}» не должно быть переводов строк")
    return value


def normalize_addresses(field: str, values: list[str] | None) -> list[str]:
    """Проверить список адресов. Принимает «Имя <a@b.c>» и «a@b.c»."""
    result: list[str] = []
    for raw in values or []:
        _no_newlines(field, raw)
        if not raw.strip():
            continue
        parsed = [(n, a) for n, a in email.utils.getaddresses([raw]) if a]
        if not parsed:
            raise ComposeError(f"в поле «{field}» не удалось разобрать адрес")
        for name, addr in parsed:
            if not _ADDR_RE.match(addr):
                # Сам адрес в текст ошибки не кладём: он может прийти из чужого письма.
                raise ComposeError(f"в поле «{field}» неверный адрес")
            if any(c in name for c in "\r\n\x00"):
                raise ComposeError(f"в поле «{field}» не должно быть переводов строк")
            result.append(email.utils.formataddr((name, addr)) if name else addr)
    if len(result) > MAX_RECIPIENTS:
        raise ComposeError(f"в поле «{field}» больше {MAX_RECIPIENTS} адресов")
    return result


def reply_subject(subject: str) -> str:
    return subject if re.match(r"^\s*(re|ответ)\s*:", subject, re.IGNORECASE) else f"Re: {subject}"


def build_message(
    *,
    sender: str,
    to: list[str] | None,
    subject: str,
    body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    reply: ReplyContext | None = None,
) -> EmailMessage:
    to_list = normalize_addresses("to", to)
    cc_list = normalize_addresses("cc", cc)
    bcc_list = normalize_addresses("bcc", bcc)
    _no_newlines("subject", subject)
    if len(subject) > MAX_SUBJECT_CHARS:
        raise ComposeError("слишком длинная тема")
    if len(body) > MAX_BODY_CHARS:
        raise ComposeError(f"текст письма длиннее {MAX_BODY_CHARS} символов")
    if "\x00" in body:
        raise ComposeError("в тексте письма нулевой байт")

    try:
        return _assemble(sender, to_list, cc_list, bcc_list, subject, body, reply)
    except ComposeError:
        raise
    except ValueError:
        raise ComposeError("неверное значение одного из полей письма") from None


def _assemble(
    sender: str,
    to_list: list[str],
    cc_list: list[str],
    bcc_list: list[str],
    subject: str,
    body: str,
    reply: ReplyContext | None,
) -> EmailMessage:
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = sender
    if to_list:
        msg["To"] = ", ".join(to_list)
    if cc_list:
        msg["Cc"] = ", ".join(cc_list)
    if bcc_list:
        # В черновике Bcc хранится, чтобы клиент iCloud показал его при отправке.
        msg["Bcc"] = ", ".join(bcc_list)
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    domain = sender.rsplit("@", 1)[-1]
    msg["Message-ID"] = email.utils.make_msgid(domain=domain)
    if reply is not None and reply.message_id:
        msg["In-Reply-To"] = _no_newlines("In-Reply-To", reply.message_id)
        refs = " ".join(x for x in (reply.references, reply.message_id) if x)
        msg["References"] = _no_newlines("References", refs)
    msg.set_content(body, charset="utf-8")
    return msg
