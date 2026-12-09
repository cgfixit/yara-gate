"""Single-stream compression: lzip, .lzma, and zlib are opened; Unix compress is unsupported."""

import lzma
import struct
import zlib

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
    # Bytes after the last member that begin no other are ignored, as lzip ignores them.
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
