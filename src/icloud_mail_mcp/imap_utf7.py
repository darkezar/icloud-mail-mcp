"""Кодек modified UTF-7 для имён почтовых ящиков IMAP (RFC 3501, раздел 5.1.3)."""

import base64 as _base64
from itertools import groupby as _groupby

_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,"


def _is_printable_ascii(char: str) -> bool:
    return "\x20" <= char <= "\x7e"


def encode(name: str) -> str:
    parts: list[str] = []
    for printable, chars in _groupby(name, key=_is_printable_ascii):
        run = "".join(chars)
        if printable:
            parts.append(run.replace("&", "&-"))
        else:
            encoded = _base64.b64encode(run.encode("utf-16-be")).decode("ascii")
            parts.append("&" + encoded.rstrip("=").replace("/", ",") + "-")
    return "".join(parts)


def decode(name: str) -> str:
    parts: list[str] = []
    index = 0
    try:
        while index < len(name):
            char = name[index]
            if char != "&":
                if not _is_printable_ascii(char):
                    raise ValueError("expected printable ASCII")
                parts.append(char)
                index += 1
                continue

            end = name.find("-", index + 1)
            if end == -1:
                raise ValueError("unterminated shift sequence")
            encoded = name[index + 1 : end]
            if not encoded:
                parts.append("&")
            else:
                if any(char not in _BASE64_ALPHABET for char in encoded) or len(encoded) % 4 == 1:
                    raise ValueError("invalid modified base64")
                padded = encoded.replace(",", "/") + "=" * (-len(encoded) % 4)
                parts.append(_base64.b64decode(padded, validate=True).decode("utf-16-be"))
            index = end + 1
    except ValueError as exc:
        raise ValueError(f"invalid modified UTF-7: {name!r}") from exc
    return "".join(parts)
