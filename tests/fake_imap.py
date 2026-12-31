"""Поддельный IMAP-сервер для тестов: TLS, литералы, EXAMINE/SELECT, UID SEARCH/FETCH, APPEND.

Сервер ведёт журнал всех команд, чтобы тесты проверяли, что клиент не шлёт ничего, что меняет
почту (STORE, COPY, EXPUNGE, SELECT, BODY[] без PEEK), и что флаг \\Seen не появляется.
Поведение повторяет iCloud там, где это важно клиенту: «N:*» включает последнее письмо, UID в
ответе FETCH может стоять после литерала.
"""

from __future__ import annotations

import email
import email.policy
import re
import socketserver
import ssl
import threading
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


@dataclass
class FakeMessage:
    uid: int
    raw: bytes
    flags: set[str] = field(default_factory=set)
    internaldate: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class FakeMailbox:
    name: str  # в modified UTF-7, как на проводе
    attrs: tuple[str, ...] = ("\\HasNoChildren",)
    uidvalidity: int = 1000
    uidnext: int = 1
    messages: list[FakeMessage] = field(default_factory=list)

    def add(self, raw: bytes, flags: set[str] | None = None, when: datetime | None = None) -> FakeMessage:
        msg = FakeMessage(self.uidnext, raw, set(flags or ()), when or datetime.now(UTC))
        self.uidnext += 1
        self.messages.append(msg)
        return msg


class Literal(bytes):
    pass


def tokenize(segments: list[bytes | Literal]) -> list[Any]:
    """Разбор аргументов IMAP: атомы, строки в кавычках, литералы, списки в скобках."""
    tokens: list[Any] = []
    stack: list[list[Any]] = [tokens]
    for seg in segments:
        if isinstance(seg, Literal):
            stack[-1].append(bytes(seg))
            continue
        text = seg.decode("utf-8", "replace")
        i = 0
        while i < len(text):
            c = text[i]
            if c in " \r\n":
                i += 1
            elif c == "(":
                new: list[Any] = []
                stack[-1].append(new)
                stack.append(new)
                i += 1
            elif c == ")":
                if len(stack) > 1:
                    stack.pop()
                i += 1
            elif c == '"':
                j, buf = i + 1, []
                while j < len(text) and text[j] != '"':
                    if text[j] == "\\" and j + 1 < len(text):
                        j += 1
                    buf.append(text[j])
                    j += 1
                stack[-1].append("".join(buf))
                i = j + 1
            else:
                j, depth = i, 0
                while j < len(text) and (depth or text[j] not in " ()\r\n"):
                    if text[j] == "[":
                        depth += 1
                    elif text[j] == "]":
                        depth -= 1
                    j += 1
                stack[-1].append(text[i:j])
                i = j
    return tokens


def _header_part(raw: bytes) -> bytes:
    idx = raw.find(b"\r\n\r\n")
    if idx != -1:
        return raw[: idx + 4]
    idx = raw.find(b"\n\n")
    return raw[: idx + 2] if idx != -1 else raw


def _header_fields(raw: bytes, names: list[str]) -> bytes:
    wanted = {n.lower() for n in names}
    out, keep = [], False
    for line in _header_part(raw).splitlines(keepends=True):
        if line[:1] in (b" ", b"\t"):
            if keep:
                out.append(line)
            continue
        name = line.split(b":", 1)[0].decode("latin-1").strip().lower()
        keep = name in wanted
        if keep:
            out.append(line)
    return b"".join(out) + b"\r\n"


def _searchable(raw: bytes) -> dict[str, str]:
    msg = email.message_from_bytes(raw, policy=email.policy.default)

    def h(name: str) -> str:
        try:
            return str(msg.get(name, "")).lower()
        except Exception:
            return ""

    texts = []
    for part in msg.walk():
        if part.get_content_maintype() == "text":
            try:
                texts.append(part.get_content())
            except Exception:
                texts.append((part.get_payload(decode=True) or b"").decode("utf-8", "replace"))
    headers = " ".join(h(n) for n in ("from", "to", "cc", "subject"))
    return {
        "from": h("from"),
        "to": h("to"),
        "subject": h("subject"),
        "text": (headers + " " + " ".join(texts)).lower(),
    }


def _imap_date(value: str) -> date:
    d, m, y = value.split("-")
    return date(int(y), MONTHS.index(m.title()) + 1, int(d))


def _internaldate(dt: datetime) -> str:
    off = dt.utcoffset() or (dt - dt)
    mins = int(off.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return f"{dt.day:02d}-{MONTHS[dt.month - 1]}-{dt.year} {dt:%H:%M:%S} {sign}{mins // 60:02d}{mins % 60:02d}"


class FakeImapServer:
    def __init__(self, user: str, password: str, ssl_context: ssl.SSLContext) -> None:
        self.user = user
        self.password = password
        self.ssl_context = ssl_context
        self.mailboxes: dict[str, FakeMailbox] = {}
        self.log: list[str] = []
        self.received: list[bytes] = []
        self.lock = threading.Lock()
        self._server: socketserver.ThreadingTCPServer | None = None

    def mailbox(self, name: str, attrs: tuple[str, ...] = ("\\HasNoChildren",), uidvalidity: int = 1000) -> FakeMailbox:
        box = FakeMailbox(name, attrs, uidvalidity)
        self.mailboxes[name] = box
        return box

    # -- запуск --

    def start(self) -> int:
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def setup(self) -> None:
                self.request = outer.ssl_context.wrap_socket(self.request, server_side=True)
                super().setup()

            def handle(self) -> None:
                _Session(outer, self).run()

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self._server.server_address[1]

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    def commands(self) -> list[str]:
        with self.lock:
            return list(self.log)


class _Session:
    def __init__(self, server: FakeImapServer, handler: socketserver.StreamRequestHandler) -> None:
        self.s = server
        self.r = handler.rfile
        self.w = handler.wfile
        self.authed = False
        self.box: FakeMailbox | None = None
        self.readonly = True

    def send(self, data: bytes | str) -> None:
        self.w.write(data.encode("utf-8") if isinstance(data, str) else data)
        self.w.flush()

    def read_command(self) -> list[bytes | Literal] | None:
        segments: list[bytes | Literal] = []
        while True:
            line = self.r.readline()
            if not line:
                return None
            with self.s.lock:
                self.s.received.append(line)
            m = re.search(rb"\{(\d+)\}\r\n$", line)
            if not m:
                segments.append(line)
                return segments
            segments.append(line[: m.start()])
            self.send("+ go ahead\r\n")
            data = self.r.read(int(m.group(1)))
            with self.s.lock:
                self.s.received.append(data)
            segments.append(Literal(data))

    def run(self) -> None:
        self.send("* OK [CAPABILITY IMAP4rev1 UIDPLUS] fake ready\r\n")
        while True:
            segments = self.read_command()
            if segments is None:
                return
            tokens = tokenize(segments)
            if len(tokens) < 2:
                self.send("* BAD empty\r\n")
                continue
            tag, cmd, args = tokens[0], str(tokens[1]).upper(), tokens[2:]
            name = cmd
            if cmd == "UID" and args:
                name = f"UID {str(args[0]).upper()}"
            with self.s.lock:
                self.s.log.append(name)
            try:
                if not self.dispatch(tag, cmd, args):
                    return
            except Exception as exc:
                self.send(f"{tag} BAD {type(exc).__name__}\r\n")

    def dispatch(self, tag: str, cmd: str, args: list[Any]) -> bool:
        if cmd == "CAPABILITY":
            self.send("* CAPABILITY IMAP4rev1 UIDPLUS\r\n")
        elif cmd == "NOOP":
            pass
        elif cmd == "LOGOUT":
            self.send("* BYE bye\r\n")
            self.send(f"{tag} OK LOGOUT done\r\n")
            return False
        elif cmd == "LOGIN":
            user = args[0].decode() if isinstance(args[0], bytes) else args[0]
            pw = args[1].decode() if isinstance(args[1], bytes) else args[1]
            if user == self.s.user and pw == self.s.password:
                self.authed = True
            else:
                self.send(f"{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n")
                return True
        elif not self.authed:
            self.send(f"{tag} NO not authenticated\r\n")
            return True
        elif cmd == "LIST":
            for box in self.s.mailboxes.values():
                self.send(f'* LIST ({" ".join(box.attrs)}) "/" "{box.name}"\r\n')
        elif cmd == "STATUS":
            box = self.s.mailboxes[self._name(args[0])]
            unseen = sum(1 for m in box.messages if "\\Seen" not in m.flags)
            self.send(f'* STATUS "{box.name}" (MESSAGES {len(box.messages)} UNSEEN {unseen})\r\n')
        elif cmd in ("SELECT", "EXAMINE"):
            name = self._name(args[0])
            if name not in self.s.mailboxes:
                self.send(f"{tag} NO no such mailbox\r\n")
                return True
            self.box = self.s.mailboxes[name]
            self.readonly = cmd == "EXAMINE"
            self.send(f"* {len(self.box.messages)} EXISTS\r\n")
            self.send(f"* OK [UIDVALIDITY {self.box.uidvalidity}] ok\r\n")
            self.send(f"* OK [UIDNEXT {self.box.uidnext}] ok\r\n")
            self.send(f"{tag} OK [{'READ-ONLY' if self.readonly else 'READ-WRITE'}] done\r\n")
            return True
        elif cmd == "UID":
            sub = str(args[0]).upper()
            if sub == "SEARCH":
                self.search(args[1:])
            elif sub == "FETCH":
                self.fetch(str(args[1]), args[2])
            elif sub == "STORE":
                self.store(str(args[1]), args[2:])
            # COPY/MOVE и прочее: только журнал.
        elif cmd == "APPEND":
            self.append(args)
        elif cmd in ("STORE", "EXPUNGE", "COPY", "MOVE", "DELETE", "CREATE", "RENAME"):
            pass  # журнал уже записан; тесты проверяют, что этого не было
        else:
            self.send(f"{tag} BAD unknown command\r\n")
            return True
        self.send(f"{tag} OK {cmd} completed\r\n")
        return True

    def _name(self, token: Any) -> str:
        return token.decode() if isinstance(token, bytes) else str(token)

    def _uidset(self, spec: str) -> set[int]:
        assert self.box is not None
        uids = [m.uid for m in self.box.messages]
        top = max(uids) if uids else 0
        result: set[int] = set()
        for part in spec.split(","):
            if ":" in part:
                a, b = part.split(":")
                lo = top if a == "*" else int(a)
                hi = top if b == "*" else int(b)
                lo, hi = min(lo, hi), max(lo, hi)
                result.update(u for u in uids if lo <= u <= hi)
            else:
                v = top if part == "*" else int(part)
                result.update(u for u in uids if u == v)
        return result

    def search(self, crit: list[Any]) -> None:
        assert self.box is not None
        msgs = list(self.box.messages)
        i = 0
        while i < len(crit):
            key = str(crit[i]).upper() if not isinstance(crit[i], bytes) else ""
            if key == "CHARSET":
                i += 2
                continue
            if key == "ALL":
                i += 1
                continue
            if key in ("UNSEEN", "SEEN"):
                want = key == "SEEN"
                msgs = [m for m in msgs if ("\\Seen" in m.flags) == want]
                i += 1
                continue
            if key in ("SINCE", "BEFORE"):
                d = _imap_date(str(crit[i + 1]))
                if key == "SINCE":
                    msgs = [m for m in msgs if m.internaldate.date() >= d]
                else:
                    msgs = [m for m in msgs if m.internaldate.date() < d]
                i += 2
                continue
            if key == "UID":
                allowed = self._uidset(str(crit[i + 1]))
                msgs = [m for m in msgs if m.uid in allowed]
                i += 2
                continue
            if key in ("FROM", "TO", "SUBJECT", "TEXT", "BODY"):
                raw = crit[i + 1]
                needle = (raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)).lower()
                field_name = "text" if key in ("TEXT", "BODY") else key.lower()
                msgs = [m for m in msgs if needle in _searchable(m.raw)[field_name]]
                i += 2
                continue
            raise ValueError(f"unsupported search key {key}")
        self.send("* SEARCH" + "".join(f" {m.uid}" for m in msgs) + "\r\n")

    def fetch(self, spec: str, items: Any) -> None:
        assert self.box is not None
        wanted = self._uidset(spec)
        # Атом с [...] токенизатор читает целиком, вместе с пробелами и скобками внутри.
        flat = [str(it).upper() for it in (items if isinstance(items, list) else [items])]
        for seq, m in enumerate(self.box.messages, start=1):
            if m.uid not in wanted:
                continue
            parts: list[str] = []
            literal: tuple[str, bytes] | None = None
            for it in flat:
                if it == "UID":
                    continue  # UID пишем в конце, после литерала, как делает iCloud
                if it == "FLAGS":
                    parts.append(f"FLAGS ({' '.join(sorted(m.flags))})")
                elif it == "INTERNALDATE":
                    parts.append(f'INTERNALDATE "{_internaldate(m.internaldate)}"')
                elif it == "RFC822.SIZE":
                    parts.append(f"RFC822.SIZE {len(m.raw)}")
                elif it.startswith("BODY.PEEK[") or it.startswith("BODY["):
                    peek = it.startswith("BODY.PEEK[")
                    section = it[it.index("[") + 1 : it.rindex("]")]
                    if section == "":
                        data = m.raw
                    elif section == "HEADER":
                        data = _header_part(m.raw)
                    elif section.startswith("HEADER.FIELDS"):
                        names = section[section.index("(") + 1 : section.index(")")].split()
                        data = _header_fields(m.raw, names)
                    else:
                        raise ValueError("unsupported section")
                    if not peek and not self.readonly:
                        m.flags.add("\\Seen")
                    literal = (f"BODY[{section}]", data)
                else:
                    raise ValueError(f"unsupported fetch item {it}")
            head = f"* {seq} FETCH (" + " ".join(parts)
            if literal is not None:
                head += (" " if parts else "") + f"{literal[0]} {{{len(literal[1])}}}\r\n"
                self.send(head.encode() + literal[1] + f" UID {m.uid})\r\n".encode())
            else:
                self.send(head + f" UID {m.uid})\r\n")

    def store(self, spec: str, args: list[Any]) -> None:
        assert self.box is not None
        if self.readonly:
            return
        for m in self.box.messages:
            if m.uid in self._uidset(spec):
                m.flags.update(str(f) for f in (args[1] if isinstance(args[1], list) else [args[1]]))

    def append(self, args: list[Any]) -> None:
        box = self.s.mailboxes[self._name(args[0])]
        flags: set[str] = set()
        raw = b""
        for a in args[1:]:
            if isinstance(a, list):
                flags = {str(f) for f in a}
            elif isinstance(a, bytes):
                raw = a
        box.add(raw, flags)
