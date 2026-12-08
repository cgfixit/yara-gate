"""A Word part whose fields were not read makes the scan incomplete, and the byte test reads
DDE as a word where the reader did read the part."""

from __future__ import annotations

from pathlib import Path

import pytest

from yara_gate import heuristics, samples
from yara_gate.models import ScanPolicy, exit_code
from yara_gate.scanner import scan_bytes

_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_W = f'xmlns:w="{_NS}"'.encode()
_OPEN = b'<?xml version="1.0"?><w:document ' + _W + b">"
_CLOSE = b"</w:document>"
_DDE = b'<w:fldSimple w:instr=" DDEAUTO &quot;inert&quot; &quot;inert&quot; "/>'
_SMALL = b'<w:fldSimple w:instr=" ddeauto &quot;inert&quot; &quot;inert&quot; "/>'
_PAGE = b'<w:fldSimple w:instr=" PAGE "/>'
_LONG_TAG = b'<w:pict points="' + b"0,0 " * 17000 + b'"/>'
_PAGE_FIELD = (
    b'<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGE </w:instrText></w:r>'
    b'<w:r><w:fldChar w:fldCharType="end"/></w:r>'
)
_DOCTYPE = _OPEN.replace(b"?>", b"?><!DOCTYPE w:document>", 1)


def _read(data: bytes, name: str = "word/document.xml") -> tuple[list[str], str | None]:
    found, error = heuristics.ooxml_structure_findings(Path(name), data)
    return [item.rule_id for item in found], error


def _other(namespace: bytes) -> bytes:
    return _OPEN.replace(_W, namespace)


@pytest.mark.parametrize(
    "part",
    [
        pytest.param(_OPEN + _PAGE + _LONG_TAG + _CLOSE, id="tag over 64 KiB"),
        pytest.param(_DOCTYPE + _PAGE + _CLOSE, id="doctype"),
        pytest.param(_OPEN + _PAGE, id="not well-formed"),
        pytest.param(
            _OPEN + b'<w:fldChar w:fldCharType="begin"/>' * 65 + b"<w:instrText/>" + _CLOSE,
            id="past 64 nested fields",
        ),
        pytest.param(
            _other(b'xmlns:w="http://purl.oclc.org/ooxml/wordprocessingml/main"')
            + _PAGE
            + _LONG_TAG
            + _CLOSE,
            id="strict namespace",
        ),
        pytest.param(
            _other(b"xmlns:w='" + _NS.encode() + b"'") + _PAGE + _LONG_TAG + _CLOSE,
            id="single quotes",
        ),
        pytest.param(
            _other(_W.replace(b"http:", b"http&#58;")) + _PAGE + _LONG_TAG + _CLOSE,
            id="namespace through a character reference",
        ),
        pytest.param(
            _OPEN.replace(
                b"?>", f'?><!DOCTYPE w:document [<!ENTITY ns "{_NS}">]>'.encode(), 1
            ).replace(_W, b'xmlns:w="&ns;"')
            + _PAGE
            + _CLOSE,
            id="namespace through an entity",
        ),
        pytest.param(
            _OPEN.replace(
                b"?>",
                f'?><!DOCTYPE w:document [<!ATTLIST w:document xmlns:w CDATA "{_NS}">]>'.encode(),
                1,
            ).replace(b" " + _W, b"")
            + _PAGE
            + _CLOSE,
            id="namespace through an attribute default",
        ),
        pytest.param(
            b"\xff\xfe" + (_OPEN + _PAGE + _LONG_TAG + _CLOSE).decode().encode("utf-16-le"),
            id="utf-16",
        ),
    ],
)
def test_a_word_part_the_reader_left_unread_is_incomplete(part: bytes) -> None:
    assert heuristics.dde_field(part) is None
    assert _read(part) == ([], heuristics.FIELD_UNREAD)


def test_a_part_over_the_size_bound_is_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(heuristics, "_FIELD_MAX_PART", 64)
    assert _read(_OPEN + _PAGE + _CLOSE) == ([], heuristics.FIELD_UNREAD)


@pytest.mark.parametrize(
    ("name", "unit"),
    [
        (
            "fields.html",
            b"<!DOCTYPE html><html><body><p>A simple field is a <code>fldSimple</code> element; "
            b"a complex one uses <code>instrText</code> runs.</p></body></html>",
        ),
        (
            "README.md",
            b'<h1 align="center">docx notes</h1>\n\nWord writes a page number as '
            b'`<w:fldSimple w:instr=" PAGE "/>` or as instrText runs.<br>\n',
        ),
        # The same markup with the address only in escaped text: nothing is declared.
        (
            "fields.html",
            b"<!DOCTYPE html><html><body><pre>&lt;w:document xmlns:w=&quot;"
            + _NS.encode()
            + b"&quot;&gt;&lt;w:fldSimple/&gt;</pre></body></html>",
        ),
    ],
)
def test_an_unread_unit_that_declares_no_word_namespace_is_not_held(name: str, unit: bytes) -> None:
    assert heuristics.dde_field(unit) is None
    assert _read(unit, name) == ([], None)


def test_a_part_the_reader_reads_is_complete() -> None:
    assert _read(_OPEN + _PAGE + _CLOSE) == ([], None)
    assert _read(_OPEN + _DDE + _CLOSE) == (["heuristic_ooxml_dde"], None)
    # No field element: the reader has nothing to leave unread, whatever the tag's length.
    assert _read(_OPEN + _LONG_TAG + _CLOSE) == ([], None)


def test_an_unread_part_keeps_the_byte_test_it_had() -> None:
    shaded = b'<w:shd w:val="clear" w:fill="B6DDE8"/>'
    held = _read(_OPEN + shaded + _PAGE_FIELD + _LONG_TAG + _CLOSE)
    assert held == (["heuristic_ooxml_dde"], heuristics.FIELD_UNREAD)
    # A simple field carries neither marker the byte test looks for; the scan is still held.
    assert _read(_OPEN + _SMALL + _LONG_TAG + _CLOSE) == ([], heuristics.FIELD_UNREAD)


@pytest.mark.parametrize(
    "benign",
    [
        b'<w:shd w:val="clear" w:fill="B6DDE8"/>',
        b'<w:p w:rsidR="00DDE4A1"/>',
        b"<w:r><w:t>ADDENDUM A: EMBEDDED SYSTEMS, BIDDER LIST</w:t></w:r>",
        b"<w:r><w:t>DDEX and XDDE and _DDE and DDE_1 and DDEAUTOMATIC</w:t></w:r>",
    ],
)
def test_dde_inside_a_longer_token_names_no_field(benign: bytes) -> None:
    assert _read(_OPEN + benign + _PAGE_FIELD + _CLOSE) == ([], None)


@pytest.mark.parametrize(
    "instruction",
    [
        b" &quot;DDEAUTO&quot; inert inert ",
        b" \\* MERGEFORMAT DDE inert inert ",
        b" SET x DDEAuto ",
        b" QUOTE (DDE) ",
    ],
)
def test_dde_as_a_word_beside_a_field_is_still_held(instruction: bytes) -> None:
    field = (
        b'<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>'
        + instruction
        + b'</w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
    )
    part = _OPEN + b'<w:shd w:fill="B6DDE8"/>' + field + _CLOSE
    assert _read(part) == (["heuristic_ooxml_dde"], None)


@pytest.mark.parametrize("policy", list(ScanPolicy))
def test_the_scan_is_incomplete_under_every_policy(rules_copy: Path, policy: ScanPolicy) -> None:
    unread = scan_bytes(
        samples.word_unread_field_part(), name="report.docx", rules_dir=rules_copy, policy=policy
    )
    assert (unread.verdict.value, exit_code(unread)) == ("incomplete", 2)
    assert unread.incomplete_reason == heuristics.FIELD_UNREAD

    held = scan_bytes(
        samples.word_dde_shaded_table(), name="report.docx", rules_dir=rules_copy, policy=policy
    )
    assert (held.verdict.value, held.incomplete_reason) == ("block", None)
    assert {item.rule_id for item in held.findings} == {"heuristic_ooxml_dde"}

    twin = scan_bytes(
        samples.word_page_shaded_table(), name="report.docx", rules_dir=rules_copy, policy=policy
    )
    assert (twin.verdict.value, twin.findings, twin.incomplete_reason) == ("clean", [], None)


@pytest.mark.parametrize(
    "filler",
    [b"xmlns:", b"xmlns:a", b'xmlns="a', b"xmlns   ", b"xmlns:a   ", b"xmlns='a&#"],
)
def test_the_namespace_test_reads_a_repeated_declaration_once(filler: bytes) -> None:
    import time

    # 4 MiB that the reader leaves unread. The first spelling of the pattern took 5 s on 48 KiB
    # of the first filler and four times that on twice as much.
    unit = b"<x " + filler * ((4 << 20) // len(filler)) + b" <w:instrText"
    assert heuristics.dde_field(unit) is None
    began = time.perf_counter()
    heuristics.ooxml_structure_findings(Path("a.xml"), unit)
    assert time.perf_counter() - began < 5


_BINARY = b"\x00\x01\x02\xff\xfe" + b"\x00" * 64


@pytest.mark.parametrize(
    "tag",
    [
        b"<w:instrText> DDEAUTO inert inert </w:instrText>",
        b"<instrText> DDEAUTO inert inert </instrText>",
        b'<ns0:fldChar ns0:fldCharType="begin"/> DDE',
        b"<w:fldChar/> DDE",
        b"<w:instrText\n> DDE",
    ],
)
def test_a_field_tag_in_bytes_that_are_not_text_is_held(tag: bytes) -> None:
    # Bytes no reader opens, such as an archive format the scanner has no reader for.
    blob = _BINARY + _OPEN + tag + _CLOSE + _BINARY
    assert _read(blob, "snapshot.bin") == (["heuristic_ooxml_dde"], None)


@pytest.mark.parametrize(
    "named",
    [
        b'TAG_INSTRTEXT = "{%s}instrText" % NS_WORD  # DDE and DDEAUTO fields',
        b"The instrText and fldChar elements carry a DDE field; < and > open no tag here.",
        b"<w:instrTextual/> <w:fldCharacter/> <w:t>DDE</w:t>",
        b"< w:instrText> DDE",
    ],
)
def test_a_field_element_named_without_a_tag_in_such_bytes_is_not(named: bytes) -> None:
    blob = _BINARY + b'NS = "' + _NS.encode() + b'"\n' + named + _BINARY
    assert _read(blob, "snapshot.bin") == ([], None)


@pytest.mark.parametrize("policy", list(ScanPolicy))
def test_a_tar_of_scanner_source_is_clean_and_a_tar_of_a_field_blocks(
    rules_copy: Path, policy: ScanPolicy
) -> None:
    twin = scan_bytes(
        samples.tar_dde_scanner_source(), name="ddefields.tar", rules_dir=rules_copy, policy=policy
    )
    assert (twin.verdict.value, twin.findings, twin.incomplete_reason) == ("clean", [], None)

    held = scan_bytes(
        samples.tar_word_dde_part(), name="templates.tar", rules_dir=rules_copy, policy=policy
    )
    assert (held.verdict.value, held.incomplete_reason) == ("block", None)
    # The member's own field, and the same tags in the archive's bytes.
    assert {(item.rule_id, tuple(item.member_path)) for item in held.findings} == {
        ("heuristic_ooxml_dde", ()),
        ("heuristic_ooxml_dde", ("tar:1",)),
    }
