from datetime import date

import pytest

from icloud_mail_mcp.imap import ForbiddenCommand, MailError, MessageRef, SearchQuery, check_command


@pytest.mark.parametrize(
    "name",
    [
        "STORE",
        "COPY",
        "MOVE",
        "EXPUNGE",
        "DELETE",
        "SELECT",
        "CREATE",
        "RENAME",
        "SUBSCRIBE",
        "AUTHENTICATE",
        "ENABLE",
        "IDLE",
    ],
)
def test_forbidden_commands(name: str) -> None:
    with pytest.raises(ForbiddenCommand):
        check_command(name, ())


@pytest.mark.parametrize(
    "args", [("STORE", "1", "+FLAGS", "(\\Seen)"), ("COPY", "1", "Trash"), ("MOVE", "1", "Trash"), ("EXPUNGE", "1")]
)
def test_forbidden_uid_commands(args: tuple[str, ...]) -> None:
    with pytest.raises(ForbiddenCommand):
        check_command("UID", args)


@pytest.mark.parametrize(
    "items",
    [
        "(BODY[])",
        "(BODY[TEXT])",
        "(RFC822)",
        "(RFC822.TEXT)",
        "(BINARY[1])",
        "(UID BODY.PEEK[HEADER] BODY[])",
        "(body[])",
    ],
)
def test_fetch_that_marks_seen_is_refused(items: str) -> None:
    with pytest.raises(ForbiddenCommand):
        check_command("UID", ("FETCH", "1", items))


@pytest.mark.parametrize(
    "items", ["(UID BODY.PEEK[])", "(RFC822.SIZE FLAGS)", "(RFC822.HEADER)", "(UID BODY.PEEK[HEADER.FIELDS (FROM TO)])"]
)
def test_peek_fetch_allowed(items: str) -> None:
    check_command("UID", ("FETCH", "1", items))


def test_message_ref_roundtrip_and_rejects_garbage() -> None:
    ref = MessageRef("Работа/Счета", 12, 34)
    assert MessageRef.decode(ref.encode()) == ref
    for bad in ["", "m1.", "m1.!!!", "x" * 10, "m1.WyJhIiwgMSwgLTFd", "m1.WyJhIiwgdHJ1ZSwgMV0"]:
        with pytest.raises(MailError):
            MessageRef.decode(bad)


def test_search_query_split() -> None:
    q = SearchQuery(
        sender="bob@example.com",
        subject="Счёт",
        text='a"b\r\nc',
        since=date(2026, 1, 5),
        until=date(2026, 1, 31),
        unread_only=True,
    )
    assert q.ascii_criteria() == [
        "SINCE",
        "05-Jan-2026",
        "BEFORE",
        "01-Feb-2026",
        "UNSEEN",
        "FROM",
        '"bob@example.com"',
        "TEXT",
        '"a\\"b c"',
    ]
    assert q.non_ascii_criteria() == [("SUBJECT", "Счёт")]
