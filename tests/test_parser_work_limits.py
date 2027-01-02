"""Ordinary documents exercise parser work limits before bulk object allocation."""

import email.message
import io
import math
import re
import struct
import zipfile
from unittest.mock import patch

import pytest

from yara_gate import content, htmlhidden, pdftext
from yara_gate.content import Budget, ContentLimit, ContentUnit


def _zip(count: int, *, note: bytes = b"notes") -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for index in range(count):
            archive.writestr(f"notes-{index}.txt", note)
    return stream.getvalue()


def _zip64(data: bytes) -> bytes:
    end = len(data) - 22
    count = int.from_bytes(data[end + 10 : end + 12], "little")
    size, offset = struct.unpack_from("<II", data, end + 12)
    record = struct.pack(
        "<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, size, offset
    )
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, end, 1)
    return data[:end] + record + locator + data[end:]


def _mail(count: int) -> bytes:
    return (
        b"From: editor@example.invalid\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=part\r\n\r\n"
        + b"--part\r\nContent-Type: text/plain\r\n\r\nnotes\r\n" * count
        + b"--part--\r\n"
    )


@pytest.mark.parametrize("prefix", [b"", b"#!/usr/bin/python\n"])
@pytest.mark.parametrize("zip64", [False, True])
def test_zip_preflight_counts_records_before_allocating(prefix: bytes, zip64: bool) -> None:
    data = _zip(5)
    if zip64:
        data = _zip64(data)
    # Existing nested members use the same allowance, even during trailing-zip recognition.
    budget = Budget(math.inf, members=content.MAX_MEMBERS - 4)
    with patch.object(zipfile.ZipInfo, "__init__", side_effect=AssertionError("allocated")):
        with pytest.raises(ContentLimit, match="archive members exceed 1000"):
            list(content.content_units(ContentUnit("notes.zip", prefix + data), budget))


def test_zip_preflight_does_not_count_signatures_inside_members_or_comments() -> None:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("notes.txt", b"PK\x01\x02" * 8)
        archive.comment = b"PK\x01\x02" * 8
    budget = Budget(math.inf, members=content.MAX_MEMBERS - 1)
    parts = list(content.content_units(ContentUnit("notes.zip", stream.getvalue()), budget))
    assert parts[0].data == b"PK\x01\x02" * 8
    assert budget.members == content.MAX_MEMBERS


@pytest.mark.parametrize("prefix", [b"", b"notes\n"])
def test_small_zip64_keeps_its_members(prefix: bytes) -> None:
    data = prefix + _zip64(_zip(2))
    budget = Budget(math.inf)
    parts = list(content.content_units(ContentUnit("notes.zip", data), budget))
    assert [part.data for part in parts[:-1]] == [b"notes", b"notes"]
    assert budget.members == 2


@pytest.mark.parametrize("prefix", [b"", b"#!/usr/bin/python\n"])
def test_a_directory_record_longer_than_the_directory_keeps_its_member(prefix: bytes) -> None:
    data = bytearray(_zip(2))
    # zipfile cuts the last record's comment at the directory's end and reads the member.
    struct.pack_into("<H", data, data.rfind(b"PK\x01\x02") + 32, 5)
    budget = Budget(math.inf)
    parts = list(content.content_units(ContentUnit("notes.pyz", prefix + bytes(data)), budget))
    assert [part.data for part in parts[:2]] == [b"notes", b"notes"]
    assert budget.members == 2


def test_concatenated_zip_preflight_uses_remaining_members() -> None:
    data = _zip(3) + _zip(2)
    budget = Budget(math.inf, members=content.MAX_MEMBERS - 4)
    with pytest.raises(ContentLimit, match="archive members exceed 1000"):
        list(content.content_units(ContentUnit("notes.zip", data), budget))
    assert budget.members == content.MAX_MEMBERS - 2


def test_mail_construction_is_bounded_before_leaf_iteration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(content, "MAX_MIME_NODES", 12)
    original = email.message.Message.__init__
    built = 0

    def count(self: email.message.Message, *args: object, **kwargs: object) -> None:
        nonlocal built
        built += 1
        original(self, *args, **kwargs)

    budget = Budget(math.inf)
    with patch.object(email.message.Message, "__init__", count):
        with pytest.raises(ContentLimit, match="mail structure exceeds"):
            list(content.content_units(ContentUnit("notes.eml", _mail(16)), budget))
    assert built == 12
    assert budget.members == 0


def test_mail_still_counts_leaves_and_checks_incremental_feeds() -> None:
    budget = Budget(math.inf, members=content.MAX_MEMBERS - 3)
    parts = list(content.content_units(ContentUnit("notes.eml", _mail(3)), budget))
    assert len(parts) == 4
    assert budget.members == content.MAX_MEMBERS
    with patch.object(email.parser.BytesFeedParser, "feed", autospec=True) as feed:
        list(content._mime_members(ContentUnit("notes.eml", _mail(1600)), Budget(math.inf)))
    assert len(feed.call_args_list) > 1
    assert all(len(call.args[1]) <= 64 * 1024 for call in feed.call_args_list)


def test_reopened_styles_are_parsed_once_per_document() -> None:
    markup = '<p><i style="color:blue;' + "opacity:0;" * 32 + '">notes<p>' * 32 + "</i>"
    with patch.object(htmlhidden, "_css_declarations", wraps=htmlhidden._css_declarations) as parse:
        first = htmlhidden.html_hidden_texts("notes.html", markup, Budget(math.inf))
        second = htmlhidden.html_hidden_texts("notes.html", markup, Budget(math.inf))
    assert first == second
    assert parse.call_count == 2


def test_quoted_css_urls_do_not_copy_the_remaining_style() -> None:
    class CountedStyle(str):
        copied = 0

        def __getitem__(self, key: int | slice) -> str:
            result = super().__getitem__(key)
            if isinstance(key, slice) and key.stop is None:
                self.copied += len(result)
            return result

    style = CountedStyle('background:url("notes");' * 64)
    assert htmlhidden._css_parts(style) == ['background:url("notes")'] * 64 + [""]
    assert style.copied <= len(style)


def test_unfinished_hex_strings_leave_later_text_readable() -> None:
    tokens = list(pdftext._tokens(b"<a " * 64 + b"(notes) Tj"))
    assert tokens[-2] == b"notes"
    assert list(pdftext._tokens(b"<6e6f746573> Tj"))[0] == b"notes"


@pytest.mark.parametrize("padding", [0, 8191, 8192, 8193])
def test_font_dictionary_search_keeps_the_old_window(padding: int) -> None:
    source = b"/#46ont <<" + b" " * padding + b">> /Font << /F1 2 0 R >>"
    old = re.compile(pdftext._FONT_KEY + rb"[\x00\t\n\f\r ]*(<<.{0,8192}?>>)", re.DOTALL)
    expected = [(match.end(1), match.group(2)) for match in old.finditer(source)]
    assert list(pdftext._font_resources(source, Budget(math.inf))) == expected


def test_font_dictionary_search_does_not_repeat_failed_windows() -> None:
    class CountedSource(bytes):
        searched = 0

        def find(self, sub: bytes, start: int = 0, end: int | None = None) -> int:
            self.searched += (len(self) if end is None else end) - start
            return super().find(sub, start, end)

    source = CountedSource(b"/Font <<\n" * 1024)
    assert list(pdftext._font_resources(source, Budget(math.inf))) == []
    assert source.searched <= len(source) + 1024
