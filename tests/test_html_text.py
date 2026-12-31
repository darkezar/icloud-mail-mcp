import pytest

from icloud_mail_mcp.html_text import html_to_text


def test_plain_paragraphs() -> None:
    result = html_to_text("<p>Привет</p><p>мир</p>")
    assert [line for line in result.splitlines() if line] == ["Привет", "мир"]


def test_br() -> None:
    assert html_to_text("a<br>b<br/>c").splitlines() == ["a", "b", "c"]


def test_entities() -> None:
    assert html_to_text("Tom &amp; Jerry&nbsp;&mdash; &#1055;&#1088;&#1080;") == "Tom & Jerry — При"


def test_script_style_head_dropped() -> None:
    html = (
        "<html><head><title>T</title><style>p{}</style></head>"
        "<body><script>alert(1)</script><p>Текст</p></body></html>"
    )
    assert html_to_text(html) == "Текст"


def test_nested_skip() -> None:
    assert html_to_text("<svg><g><text>x</text></g></svg>ok") == "ok"


def test_links() -> None:
    assert html_to_text('<a href="https://example.com/x">Сайт</a>') == "Сайт (https://example.com/x)"
    assert html_to_text('<a href="https://example.com">https://example.com</a>') == "https://example.com"
    assert html_to_text('<a href="javascript:alert(1)">клик</a>') == "клик"


def test_image_alt() -> None:
    with_alt = html_to_text('<img src="https://tracker.example/p.gif" alt="Логотип">')
    without_alt = html_to_text('<img src="https://tracker.example/p.gif">')
    assert with_alt == "[изображение: Логотип]"
    assert without_alt == ""
    assert "tracker" not in with_alt
    assert "tracker" not in without_alt


def test_lists() -> None:
    html = "<ul><li>один</li><li>два</li></ul>"
    assert html_to_text(html).splitlines() == ["- один", "- два"]


def test_table() -> None:
    html = "<table><tr><td>a</td><td>b</td></tr><tr><td>c</td><td>d</td></tr></table>"
    result = html_to_text(html)
    assert [line for line in result.splitlines() if line] == ["a | b", "c | d"]


def test_pre_preserved() -> None:
    assert "a  b" in html_to_text("<pre>a  b\n  c</pre>")


def test_whitespace_collapsed() -> None:
    assert html_to_text("<p>a \n\t  b</p>") == "a b"


def test_blank_lines_limited() -> None:
    assert "\n\n\n" not in html_to_text("<p>a</p><p></p><p></p><p></p><p>b</p>")


@pytest.mark.parametrize(
    "html",
    ["<p><b>x", "</div></p>y", "<a href=>z", "<<<>>>", "", "<!-- c -->w", "<p>" * 1000],
)
def test_broken_html_never_raises(html: str) -> None:
    assert isinstance(html_to_text(html), str)


def test_comment_dropped() -> None:
    assert html_to_text("a<!-- секрет -->b") == "ab"
