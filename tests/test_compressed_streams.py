"""Single-stream compression: lzip, .lzma, and zlib are opened; Unix compress is unsupported."""

import bz2
import io
import lzma
import math
import struct
import zipfile
import zlib
from collections.abc import Callable

import pytest

from yara_gate.content import Budget, ContentLimit, ContentUnit, content_units
from yara_gate.samples import injection_markdown
from yara_gate.scanner import scan_bytes

_PHRASE = "agent_prompt_injection_phrases"
_LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}


def _lzip(body: bytes) -> bytes:
    """One lzip member, as ``lzip`` writes it: header, LZMA with an end marker, trailer."""
    stream = lzma.compress(body, format=lzma.FORMAT_RAW, filters=[_LZMA1])
    member = b"LZIP\x01\x10" + stream
    return member + struct.pack("<IQQ", zlib.crc32(body), len(body), len(member) + 20)


def _phrase_paths(data: bytes, name: str) -> tuple[str | None, set[str]]:
    result = scan_bytes(data, name=name)
    paths = {"/".join(f.member_path) for f in result.findings if f.rule_id == _PHRASE}
    return result.incomplete_reason, paths


def _alone(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE)


@pytest.mark.parametrize("encode", [bz2.compress, lzma.compress, _alone, _lzip, zlib.compress])
def test_stream_remainder_is_a_separate_member(encode: Callable[[bytes], bytes]) -> None:
    stream = encode(b"notes")
    tail = io.BytesIO()
    with zipfile.ZipFile(tail, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("other.txt", "More notes")
    budget = Budget(math.inf)
    parts = list(content_units(ContentUnit("notes", stream + tail.getvalue()), budget))
    assert [part.data for part in parts[:-1]] == [b"notes", b"More notes", tail.getvalue()]
    assert parts[1].member_path[-1] == "zip:0"
    assert parts[1].member_path[0].endswith(":1")
    assert budget.members == 3
    assert budget.expanded == 15 + len(tail.getvalue())
    padded = scan_bytes(stream + bytes(512), name="notes")
    assert padded.units_scanned == 2 and padded.incomplete_reason is None
    with pytest.raises(ContentLimit, match="archive members"):
        list(content_units(ContentUnit("notes", stream + b"extra"), Budget(math.inf, members=999)))


@pytest.mark.parametrize("encode", [bz2.compress, lzma.compress, _alone, _lzip])
def test_concatenated_frames_remain_one_reading(encode: Callable[[bytes], bytes]) -> None:
    data = encode(b"first ") + encode(b"") + encode(b"second") + b"notes"
    parts = list(content_units(ContentUnit("notes", data), Budget(math.inf)))
    assert [part.data for part in parts[:-1]] == [b"first second", b"notes"]


def test_stream_boundaries_with_buffered_output() -> None:
    for size in [65535, 65536, 65537, 131072]:
        body = b"A" * size
        for encode in [bz2.compress, lzma.compress, _alone, _lzip, zlib.compress]:
            data = encode(body) + b"padding"
            parts = list(content_units(ContentUnit("x", data), Budget(math.inf)))
            assert [part.data for part in parts[:-1]] == [body, b"padding"]


def test_each_stream_is_read_as_its_one_member() -> None:
    body = injection_markdown()
    assert _phrase_paths(body, "notes.md") == (None, {""})
    for name, data, path in (
        ("notes.md.lz", _lzip(body), "lzip:0"),
        ("notes.md.lz", _lzip(body[:40]) + _lzip(body[40:]), "lzip:0"),
        ("notes.md.lzma", lzma.compress(body, format=lzma.FORMAT_ALONE), "lzma:0"),
        ("notes.md.zz", zlib.compress(body), "zlib:0"),
    ):
        assert _phrase_paths(data, name) == (None, {path}), name


def test_a_damaged_lzip_or_lzma_stream_is_incomplete() -> None:
    body = injection_markdown()
    whole = _lzip(body)
    for data in (
        whole[:-20] + bytes([whole[-20] ^ 1]) + whole[-19:],  # CRC of other data
        whole[:-10],  # trailer cut short
        whole[:30],  # stream cut short
        whole + b"LZIP\x07",  # a second header lzip refuses
        lzma.compress(body, format=lzma.FORMAT_ALONE)[:30],
    ):
        reason, paths = _phrase_paths(data, "notes.lz")
        assert reason == "archive unreadable or encrypted" and not paths
    # An ordinary suffix does not change the member's own findings.
    assert _phrase_paths(whole + b"padding", "notes.lz") == (None, {"lzip:0"})


def test_zlib_opens_only_when_the_stream_reaches_its_end() -> None:
    body = injection_markdown()
    # A stream cut before its checksum is read as its bytes, as before.
    assert _phrase_paths(zlib.compress(body)[:-6], "notes.zz") == (None, set())
    # Text that begins with a valid zlib header is text.
    text = b"x^2 + y^2 = z^2 is the equation of a cone.\n"
    result = scan_bytes(text, name="cone.txt")
    assert result.incomplete_reason is None and result.units_scanned == 1


def test_unix_compress_is_an_unsupported_archive() -> None:
    for flags in (b"\x90", b"\x10", b"\x89"):
        result = scan_bytes(b"\x1f\x9d" + flags + b"\x00" * 64, name="notes.md.Z")
        assert result.incomplete_reason == "unsupported archive"
    # Reserved bits set, or fewer than 9 bits a code: not a header compress writes.
    for flags in (b"\xf0", b"\x08"):
        assert scan_bytes(b"\x1f\x9d" + flags + b"text", name="x").incomplete_reason is None
