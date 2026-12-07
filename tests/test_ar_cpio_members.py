"""Members of ar and cpio archives: read in place, numbered by ordinal, and held when unreadable."""

import stat

import pytest

from yara_gate.models import Verdict
from yara_gate.samples import injection_markdown
from yara_gate.scanner import scan_bytes

_PHRASE = "agent_prompt_injection_phrases"
_REG = stat.S_IFREG | 0o644
_DIR = stat.S_IFDIR | 0o755
_LINK = stat.S_IFLNK | 0o777


def _ar(members: list[tuple[bytes, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, body in members:
        fields = (name.ljust(16), b"0".ljust(12), b"0".ljust(6), b"0".ljust(6), b"100644".ljust(8))
        out += b"".join(fields) + str(len(body)).encode().ljust(10) + b"`\n" + body
        out += b"\n" * (len(body) & 1)
    return out


def _cpio(members: list[tuple[bytes, int, bytes]], trailer: bool = True) -> bytes:
    out = b""
    for name, mode, body in members + ([(b"TRAILER!!!", 0, b"")] if trailer else []):
        fields = [0, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name) + 1, 0]
        out += b"070701" + b"".join(b"%08X" % field for field in fields) + name + b"\0"
        out += b"\0" * (-len(out) % 4) + body
        out += b"\0" * (-len(out) % 4)
    return out


def _members(data: bytes, name: str) -> set[str]:
    result = scan_bytes(data, name=name)
    assert result.incomplete_reason is None
    return {"/".join(f.member_path) for f in result.findings if f.rule_id == _PHRASE}


def test_benign_archives_are_clean() -> None:
    assert scan_bytes(_ar([(b"readme.txt/", b"notes\n")]), name="lib.a").verdict is Verdict.clean
    cpio = _cpio([(b"etc", _DIR, b""), (b"etc/readme.txt", _REG, b"notes\n")])
    assert scan_bytes(cpio, name="initrd.cpio").verdict is Verdict.clean


def test_an_ar_member_is_read_under_its_ordinal() -> None:
    data = _ar([(b"readme.txt/", b"notes\n"), (b"notes.md/", injection_markdown())])
    assert "ar:1" in _members(data, "lib.a")
    # The archive is found by its magic, not by its name.
    assert "ar:1" in _members(data, "blob.bin")


@pytest.mark.parametrize(
    "members",
    [
        # A GNU long-name table, then a member that names itself by an offset into it.
        [(b"//", b"a_long_member_name_for_notes.md/\n"), (b"/0", injection_markdown())],
        # A BSD long name stored at the head of the member body.
        [(b"#1/8", b"notes.md" + injection_markdown())],
        # A symbol table is metadata and takes no ordinal.
        [(b"/", b"\0\0\0\0"), (b"notes.md/", injection_markdown())],
    ],
    ids=["gnu-long-name", "bsd-long-name", "symbol-table"],
)
def test_ar_metadata_members_take_no_ordinal(members: list[tuple[bytes, bytes]]) -> None:
    assert _members(_ar(members), "lib.a") == {"", "ar:0"}


def test_a_cpio_directory_takes_an_ordinal_and_its_file_is_read() -> None:
    data = _cpio([(b"etc", _DIR, b""), (b"etc/notes.md", _REG, injection_markdown())])
    assert "cpio:1" in _members(data, "initrd.cpio")


def test_cpio_is_read_past_its_trailer() -> None:
    first = _cpio([(b"readme.txt", _REG, b"notes\n")])
    # An initramfs is several archives end to end, padded with zeros.
    second = _cpio([(b"notes.md", _REG, injection_markdown())])
    assert "cpio:1" in _members(first + b"\0" * 512 + second, "initrd.cpio")
    # Bytes after the trailer that are not another archive are one more member.
    assert "cpio:1" in _members(first + b"\0" * 8 + injection_markdown(), "initrd.cpio")


@pytest.mark.parametrize(
    ("data", "name", "reason"),
    [
        (_ar([(b"notes.md/", b"x" * 80)])[:-40], "lib.a", "archive unreadable or encrypted"),
        (
            _ar([(b"notes.md/", b"x")]).replace(b"`\n", b"xx", 1),
            "lib.a",
            "archive unreadable or encrypted",
        ),
        (_ar([(b"../notes.md/", b"x")]), "lib.a", "archive member escapes the archive"),
        (
            _cpio([(b"notes.md", _REG, b"x" * 200)])[:150],
            "initrd.cpio",
            "archive unreadable or encrypted",
        ),
        (
            _cpio([(b"link", _LINK, b"target")]),
            "initrd.cpio",
            "archive contains unsupported member",
        ),
        (
            _cpio([(b"../notes.md", _REG, b"x")]),
            "initrd.cpio",
            "archive member escapes the archive",
        ),
    ],
    ids=[
        "ar-size-past-end",
        "ar-header-end",
        "ar-escaping-name",
        "cpio-truncated",
        "cpio-symlink",
        "cpio-escaping-name",
    ],
)
def test_an_archive_that_cannot_be_read_whole_is_incomplete(
    data: bytes, name: str, reason: str
) -> None:
    result = scan_bytes(data, name=name)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == reason


def test_a_cpio_without_a_trailer_is_incomplete_and_keeps_what_it_read() -> None:
    data = _cpio([(b"notes.md", _REG, injection_markdown())], trailer=False)
    result = scan_bytes(data, name="initrd.cpio")
    assert result.verdict is Verdict.incomplete
    assert (_PHRASE, ("cpio:0",)) in {(f.rule_id, tuple(f.member_path)) for f in result.findings}
