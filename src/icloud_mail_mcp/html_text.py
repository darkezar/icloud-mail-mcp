"""Перевод HTML письма в простой текст без внешних библиотек и без загрузки ресурсов."""

import re as _re
from html.parser import HTMLParser as _HTMLParser

_SKIP_TAGS = {"script", "style", "head", "title", "noscript", "template", "svg"}
_BLOCK_TAGS = {
    "p",
    "div",
    "section",
    "article",
    "header",
    "footer",
    "main",
    "aside",
    "nav",
    "blockquote",
    "pre",
    "table",
    "tr",
    "ul",
    "ol",
    "dl",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "form",
    "fieldset",
    "address",
    "center",
}
_LINK_PREFIXES = ("http://", "https://", "mailto:")
_WHITESPACE = _re.compile(r"\s+")
_BLANK_LINES = _re.compile(r"\n{3,}")


class _TextExtractor(_HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skipped_tags: list[str] = []
        self._pre_depth = 0
        self._links: list[tuple[int, str]] = []
        self._line_has_text = False

    def _append(self, text: str) -> None:
        if not text:
            return
        self._parts.append(text)
        _, newline, last_line = text.rpartition("\n")
        if newline:
            self._line_has_text = bool(last_line.strip())
        elif text.strip():
            self._line_has_text = True

    def handle_data(self, data: str) -> None:
        if self._skipped_tags:
            return
        if not self._pre_depth:
            data = _WHITESPACE.sub(" ", data)
            if not self._line_has_text or (self._parts and self._parts[-1][-1].isspace()):
                data = data.lstrip(" ")
        self._append(data)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP_TAGS:
            self._skipped_tags.append(tag)
            return
        if self._skipped_tags:
            return

        if tag in _BLOCK_TAGS or tag in {"br", "li"}:
            self._append("\n")
        if tag == "pre":
            self._pre_depth += 1
        elif tag == "hr":
            self._append("----------\n")
        elif tag == "li":
            self._append("- ")
        elif tag in {"td", "th"} and self._line_has_text:
            self.handle_data(" | ")
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            self._links.append((len(self._parts), href))
        elif tag == "img":
            alt = (dict(attrs).get("alt") or "").strip()
            if alt:
                self.handle_data(f"[изображение: {alt}]")

    def handle_endtag(self, tag: str) -> None:
        skip_depth = len(self._skipped_tags)
        if skip_depth:
            if tag == self._skipped_tags[skip_depth - 1]:
                self._skipped_tags.pop()
            return

        if tag == "pre" and self._pre_depth:
            self._pre_depth -= 1
        if tag in _BLOCK_TAGS and tag != "hr":
            self._append("\n")
        if tag == "a" and self._links:
            start, href = self._links.pop()
            if href.startswith(_LINK_PREFIXES) and not self._anchor_equals(start, href):
                self.handle_data(" ")
                self._append(f"({href})")

    def _anchor_equals(self, start: int, href: str) -> bool:
        """Совпадает ли текст ссылки с адресом. Читает не больше len(href)+64 символов."""
        budget = len(href) + 64
        chunks: list[str] = []
        for i in range(start, len(self._parts)):
            part = self._parts[i]
            chunks.append(part)
            budget -= len(part)
            if budget < 0:
                return False
        return "".join(chunks).strip() == href

    def get_text(self) -> str:
        lines = "".join(self._parts).split("\n")
        text = "\n".join(line.rstrip() for line in lines)
        return _BLANK_LINES.sub("\n\n", text).strip()


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        # Возвращаем текст, собранный до ошибки парсера.
        pass
    return parser.get_text()
