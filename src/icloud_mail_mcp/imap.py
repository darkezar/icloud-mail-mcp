"""Доступ к iCloud по IMAP: только чтение и добавление черновика.

Защита от записи держится не только на том, что код не вызывает лишних команд. Класс
`_GuardedIMAP4` пропускает к серверу только команды из белого списка: папки открываются через
EXAMINE (только чтение), письма читаются через BODY.PEEK (без пометки «прочитано»), а
STORE, COPY, MOVE, EXPUNGE, DELETE, SELECT и прочие отклоняются до отправки.
"""

from __future__ import annotations

import base64
import imaplib
import json
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any

from . import imap_utf7
from .config import Config
from .parse import message_from_bytes, summary_headers


class MailError(Exception):
    """Ошибка, текст которой можно показать пользователю. Секретов в тексте нет."""


class ForbiddenCommand(MailError):
    """Попытка отправить на сервер команду, меняющую почту."""


_ALLOWED_COMMANDS = {"CAPABILITY", "LOGIN", "LOGOUT", "NOOP", "LIST", "STATUS", "EXAMINE", "UID", "APPEND"}
_ALLOWED_UID_COMMANDS = {"SEARCH", "FETCH"}
_PEEK_RE = re.compile(r"BODY\.PEEK\[", re.IGNORECASE)
_MARKS_SEEN_RE = re.compile(r"BODY\[|BINARY\[|RFC822(?!\.SIZE|\.HEADER)", re.IGNORECASE)


def check_command(name: str, args: tuple[Any, ...]) -> None:
    """Пропустить только безопасные команды. Иначе ForbiddenCommand."""
    if name not in _ALLOWED_COMMANDS:
        raise ForbiddenCommand(f"команда IMAP {name} запрещена")
    if name == "UID":
        sub = str(args[0]).upper() if args else ""
        if sub not in _ALLOWED_UID_COMMANDS:
            raise ForbiddenCommand(f"команда IMAP UID {sub} запрещена")
        if sub == "FETCH":
            items = " ".join(a.decode("ascii", "replace") if isinstance(a, bytes) else str(a) for a in args[1:])
            if _MARKS_SEEN_RE.search(_PEEK_RE.sub("", items)):
                raise ForbiddenCommand("чтение без PEEK пометило бы письмо прочитанным")


class _GuardedIMAP4(imaplib.IMAP4_SSL):
    def _command(self, name: str, *args: Any) -> str:  # type: ignore[override]
        check_command(name, args)
        return super()._command(name, *args)


# ---- идентификатор письма ----


@dataclass(frozen=True)
class MessageRef:
    folder: str
    uidvalidity: int
    uid: int

    def encode(self) -> str:
        raw = json.dumps([self.folder, self.uidvalidity, self.uid], ensure_ascii=False).encode()
        return "m1." + base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @classmethod
    def decode(cls, value: str) -> MessageRef:
        try:
            if not isinstance(value, str) or not value.startswith("m1.") or len(value) > 2000:
                raise ValueError
            body = value[3:]
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            folder, uidvalidity, uid = data
            if not (isinstance(folder, str) and type(uidvalidity) is int and type(uid) is int):
                raise ValueError
            if uid <= 0 or uidvalidity <= 0:
                raise ValueError
        except (ValueError, TypeError):
            raise MailError("неверный message_id: возьмите его из результата поиска") from None
        return cls(folder, uidvalidity, uid)


# ---- разбор ответов сервера ----


@dataclass(frozen=True)
class Mailbox:
    name: str
    raw_name: str
    flags: tuple[str, ...]

    @property
    def selectable(self) -> bool:
        return not any(f.lower() in ("\\noselect", "\\nonexistent") for f in self.flags)

    @property
    def special_use(self) -> str | None:
        for f in self.flags:
            if f.lower() in ("\\drafts", "\\sent", "\\trash", "\\junk", "\\archive", "\\flagged", "\\all"):
                return f[1:].lower()
        return None


_LIST_RE = re.compile(r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:[^"\\]|\\.)*"|NIL)\s+(?P<name>.*)$', re.DOTALL)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return re.sub(r"\\(.)", r"\1", value[1:-1])
    return value


def quote(value: str) -> str:
    """Строка IMAP в кавычках. Переводы строк и управляющие символы заменяются пробелом."""
    cleaned = "".join(" " if ord(c) < 0x20 or c == "\x7f" else c for c in value)
    return '"' + cleaned.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_list_response(data: list[Any]) -> list[Mailbox]:
    result: list[Mailbox] = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            line = item[0].decode("utf-8", "replace")
            literal_name: str | None = item[1].decode("utf-8", "replace")
        else:
            line = item.decode("utf-8", "replace")
            literal_name = None
        m = _LIST_RE.match(line)
        if not m:
            continue
        flags = tuple(m.group("flags").split())
        raw_name = literal_name if literal_name is not None else _unquote(m.group("name"))
        try:
            name = imap_utf7.decode(raw_name)
        except ValueError:
            name = raw_name
        result.append(Mailbox(name=name, raw_name=raw_name, flags=flags))
    return result


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def imap_date(d: date) -> str:
    """Дата для SEARCH без зависимости от локали процесса."""
    return f"{d.day:02d}-{_MONTHS[d.month - 1]}-{d.year}"


def _parse_internaldate(value: str) -> str | None:
    m = re.match(r"\s*(\d{1,2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})", value)
    if not m:
        return None
    try:
        month = _MONTHS.index(m.group(2).title()) + 1
        sign = 1 if m.group(7) == "+" else -1
        tz = timezone(sign * timedelta(hours=int(m.group(8)), minutes=int(m.group(9))))
        dt = datetime(
            int(m.group(3)), month, int(m.group(1)), int(m.group(4)), int(m.group(5)), int(m.group(6)), tzinfo=tz
        )
    except ValueError:
        return None
    return dt.isoformat()


@dataclass
class FetchItem:
    uid: int | None
    flags: tuple[str, ...]
    internaldate: str | None
    size: int | None
    literal: bytes | None


def _build_fetch_item(meta: bytes, literal: bytes | None) -> FetchItem:
    text = meta.decode("utf-8", "replace")
    uid = re.search(r"\bUID (\d+)", text)
    flags = re.search(r"\bFLAGS \(([^)]*)\)", text)
    idate = re.search(r'\bINTERNALDATE "([^"]+)"', text)
    size = re.search(r"\bRFC822\.SIZE (\d+)", text)
    return FetchItem(
        uid=int(uid.group(1)) if uid else None,
        flags=tuple(flags.group(1).split()) if flags else (),
        internaldate=_parse_internaldate(idate.group(1)) if idate else None,
        size=int(size.group(1)) if size else None,
        literal=literal,
    )


def iter_fetch(data: list[Any]) -> Iterator[FetchItem]:
    """Ответ imaplib на FETCH: кортежи (начало, литерал) и байтовые хвосты вида b' UID 5)'."""
    pending: tuple[bytes, bytes] | None = None
    for item in data:
        if isinstance(item, tuple):
            if pending is not None:
                yield _build_fetch_item(*pending)
            pending = (item[0], item[1])
        elif isinstance(item, bytes):
            if pending is not None:
                yield _build_fetch_item(pending[0] + b" " + item, pending[1])
                pending = None
            else:
                yield _build_fetch_item(item, None)
    if pending is not None:
        yield _build_fetch_item(*pending)


# ---- поиск ----


@dataclass(frozen=True)
class SearchQuery:
    sender: str | None = None
    recipient: str | None = None
    subject: str | None = None
    text: str | None = None
    since: date | None = None
    until: date | None = None
    unread_only: bool = False

    def _text_criteria(self) -> list[tuple[str, str]]:
        pairs = [("FROM", self.sender), ("TO", self.recipient), ("SUBJECT", self.subject), ("TEXT", self.text)]
        result = []
        for key, value in pairs:
            cleaned = " ".join(value.split()) if value else ""
            if cleaned:
                result.append((key, cleaned))
        return result

    def ascii_criteria(self) -> list[str]:
        args: list[str] = []
        if self.since:
            args += ["SINCE", imap_date(self.since)]
        if self.until:
            # BEFORE в IMAP не включает дату, а until у нас включительный.
            args += ["BEFORE", imap_date(self.until + timedelta(days=1))]
        if self.unread_only:
            args.append("UNSEEN")
        for key, value in self._text_criteria():
            if value.isascii():
                args += [key, quote(value)]
        return args

    def non_ascii_criteria(self) -> list[tuple[str, str]]:
        return [(k, v) for k, v in self._text_criteria() if not v.isascii()]


_SUMMARY_FIELDS = "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE CONTENT-TYPE)])"


def _has_flag(flags: tuple[str, ...], flag: str) -> bool:
    return any(f.lower() == flag for f in flags)


class ImapSession:
    """Одно подключение к серверу. Создаётся `MailClient.session()`."""

    def __init__(self, conn: imaplib.IMAP4, cfg: Config) -> None:
        self._conn = conn
        self._cfg = cfg
        self._mailboxes: list[Mailbox] | None = None
        self._selected: str | None = None
        self._uidvalidity: int | None = None
        self._uidnext: int | None = None

    # -- папки --

    def mailboxes(self) -> list[Mailbox]:
        if self._mailboxes is None:
            typ, data = self._conn.list('""', '"*"')
            if typ != "OK":
                raise MailError("сервер не отдал список папок")
            self._mailboxes = parse_list_response(data)
        return self._mailboxes

    def find_mailbox(self, name: str) -> Mailbox:
        boxes = self.mailboxes()
        for box in boxes:
            if box.name == name or box.raw_name == name:
                return box
        lowered = name.casefold()
        for box in boxes:
            if box.name.casefold() == lowered:
                return box
        raise MailError(f"папка «{name}» не найдена; список папок даёт list_folders")

    def drafts_mailbox(self) -> Mailbox:
        boxes = self.mailboxes()
        for box in boxes:
            if box.special_use == "drafts":
                return box
        for box in boxes:
            if box.name.casefold() in ("drafts", "черновики"):
                return box
        raise MailError("папка черновиков не найдена")

    def status(self, box: Mailbox) -> dict[str, int]:
        typ, data = self._conn.status(quote(box.raw_name), "(MESSAGES UNSEEN)")
        if typ != "OK" or not data or data[0] is None:
            return {}
        text = data[0].decode("utf-8", "replace") if isinstance(data[0], bytes) else str(data[0])
        return {k.lower(): int(v) for k, v in re.findall(r"(MESSAGES|UNSEEN) (\d+)", text)}

    def examine(self, box: Mailbox) -> tuple[int, int | None]:
        """Открыть папку только на чтение. Возвращает (UIDVALIDITY, UIDNEXT)."""
        if not box.selectable:
            raise MailError(f"папку «{box.name}» нельзя открыть")
        if self._selected == box.raw_name and self._uidvalidity is not None:
            return self._uidvalidity, self._uidnext
        typ, _ = self._conn.select(quote(box.raw_name), readonly=True)
        if typ != "OK":
            raise MailError(f"папка «{box.name}» не открылась")
        _, uv = self._conn.response("UIDVALIDITY")
        _, un = self._conn.response("UIDNEXT")
        try:
            uidvalidity = int(uv[0])
        except (TypeError, ValueError, IndexError):
            raise MailError("сервер не сообщил UIDVALIDITY") from None
        try:
            uidnext: int | None = int(un[0])
        except (TypeError, ValueError, IndexError):
            uidnext = None
        self._selected, self._uidvalidity, self._uidnext = box.raw_name, uidvalidity, uidnext
        return uidvalidity, uidnext

    # -- поиск и чтение --

    def _uid_search(self, *args: str, literal: str | None = None) -> set[int]:
        if literal is not None:
            self._conn.literal = literal.encode("utf-8")
        typ, data = self._conn.uid("SEARCH", *args)
        if typ != "OK":
            raise MailError("сервер отклонил поиск")
        uids: set[int] = set()
        for chunk in data:
            if chunk:
                uids.update(int(x) for x in chunk.split() if x.isdigit())
        return uids

    def search(self, box: Mailbox, query: SearchQuery) -> list[int]:
        self.examine(box)
        ascii_args = query.ascii_criteria()
        non_ascii = query.non_ascii_criteria()
        if not non_ascii:
            return sorted(self._uid_search(*(ascii_args or ["ALL"])))
        # Строку не-ASCII imaplib передаёт литералом, а литерал в команде один: каждое такое
        # условие ищем отдельной командой и пересекаем множества.
        result: set[int] | None = None
        for key, value in non_ascii:
            found = self._uid_search("CHARSET", "UTF-8", *ascii_args, key, literal=value)
            result = found if result is None else result & found
            if not result:
                break
        return sorted(result or ())

    def uids_after(self, box: Mailbox, last_uid: int) -> list[int]:
        self.examine(box)
        # «N:*» всегда включает последнее письмо, даже если его UID меньше N: отфильтровываем.
        found = self._uid_search("UID", f"{last_uid + 1}:*")
        return sorted(u for u in found if u > last_uid)

    def uids_since(self, box: Mailbox, since: date) -> list[int]:
        self.examine(box)
        return sorted(self._uid_search("SINCE", imap_date(since)))

    def summaries(self, box: Mailbox, uids: list[int]) -> list[dict[str, Any]]:
        if not uids:
            return []
        uidvalidity, _ = self.examine(box)
        typ, data = self._conn.uid("FETCH", ",".join(str(u) for u in uids), _SUMMARY_FIELDS)
        if typ != "OK":
            raise MailError("сервер не отдал заголовки писем")
        wanted = set(uids)
        items: dict[int, dict[str, Any]] = {}
        for item in iter_fetch(data):
            if item.uid is None or item.uid not in wanted or item.literal is None:
                continue
            headers = message_from_bytes(item.literal)
            ctype = (headers.get_content_type() or "").lower()
            items[item.uid] = {
                "message_id": MessageRef(box.name, uidvalidity, item.uid).encode(),
                "folder": box.name,
                **summary_headers(headers),
                "received": item.internaldate,
                "size_bytes": item.size,
                "unread": not _has_flag(item.flags, "\\seen"),
                "flagged": _has_flag(item.flags, "\\flagged"),
                "answered": _has_flag(item.flags, "\\answered"),
                "may_have_attachments": ctype in ("multipart/mixed", "multipart/related")
                or ctype.startswith("application/"),
            }
        return [items[u] for u in uids if u in items]

    def _check_ref(self, ref: MessageRef) -> Mailbox:
        box = self.find_mailbox(ref.folder)
        uidvalidity, _ = self.examine(box)
        if uidvalidity != ref.uidvalidity:
            raise MailError("папка перестроена на сервере, message_id устарел: повторите поиск")
        return box

    def _fetch_one(self, uid: int, items: str) -> FetchItem:
        typ, data = self._conn.uid("FETCH", str(uid), items)
        if typ != "OK":
            raise MailError("сервер не отдал письмо")
        for item in iter_fetch(data):
            if item.uid == uid:
                return item
        raise MailError("письмо не найдено: возможно, оно удалено или перемещено")

    def fetch_raw(self, ref: MessageRef) -> tuple[bytes, FetchItem]:
        self._check_ref(ref)
        meta = self._fetch_one(ref.uid, "(UID FLAGS INTERNALDATE RFC822.SIZE)")
        if meta.size is not None and meta.size > self._cfg.max_message_bytes:
            mb = meta.size / (1024 * 1024)
            raise MailError(f"письмо слишком большое ({mb:.0f} МБ) для чтения целиком")
        item = self._fetch_one(ref.uid, "(UID BODY.PEEK[])")
        if item.literal is None:
            raise MailError("сервер вернул пустое письмо")
        return item.literal, meta

    def fetch_headers(self, ref: MessageRef) -> bytes:
        self._check_ref(ref)
        item = self._fetch_one(ref.uid, "(UID BODY.PEEK[HEADER])")
        if item.literal is None:
            raise MailError("сервер не отдал заголовки письма")
        return item.literal

    # -- запись: только черновики --

    def append_draft(self, message: bytes) -> Mailbox:
        box = self.drafts_mailbox()
        typ, _ = self._conn.append(
            quote(box.raw_name), "(\\Draft \\Seen)", imaplib.Time2Internaldate(time.time()), message
        )
        if typ != "OK":
            raise MailError("сервер не сохранил черновик")
        return box


class MailClient:
    """Открывает подключения к iCloud. Одновременно — не больше трёх."""

    def __init__(self, cfg: Config) -> None:
        self._cfg = cfg
        self._slots = threading.BoundedSemaphore(3)

    @contextmanager
    def session(self) -> Iterator[ImapSession]:
        if not self._slots.acquire(timeout=self._cfg.imap_timeout):
            raise MailError("почтовый сервер занят, повторите позже")
        try:
            conn = self._connect()
            try:
                yield ImapSession(conn, self._cfg)
            finally:
                try:
                    conn.logout()
                except Exception:  # noqa: BLE001 - соединение могло уже закрыться
                    pass
        finally:
            self._slots.release()

    def _connect(self) -> imaplib.IMAP4:
        password = self._cfg.imap_password()
        try:
            conn = _GuardedIMAP4(
                self._cfg.imap_host,
                self._cfg.imap_port,
                ssl_context=self._cfg.ssl_context(),
                timeout=self._cfg.imap_timeout,
            )
        except (OSError, imaplib.IMAP4.error) as exc:
            raise MailError(f"нет связи с почтовым сервером iCloud ({type(exc).__name__})") from None
        try:
            typ, _ = conn.login(self._cfg.icloud_user, password.reveal())
        except (OSError, imaplib.IMAP4.error, UnicodeError):
            # UnicodeError: в пароле не-ASCII символ. Текст исключения не выводим — в нём символ пароля.
            typ = "NO"
        if typ != "OK":
            try:
                conn.shutdown()
            except OSError:
                pass
            raise MailError("iCloud не принял вход: проверьте адрес и пароль приложения")
        return conn
