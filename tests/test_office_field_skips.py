"""The Word field reader's unread parts are counted, and the byte test reads DDE as a word."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from yara_gate import heuristics, samples
from yara_gate.report import compact_report, write_reports
from yara_gate.scanner import scan_bytes

_W = b'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_OPEN = b'<?xml version="1.0"?><w:document ' + _W + b">"
_CLOSE = b"</w:document>"
_DDE = b'<w:fldSimple w:instr=" DDEAUTO &quot;inert&quot; &quot;inert&quot; "/>'
_PAGE = b'<w:fldSimple w:instr=" PAGE "/>'
_LONG_TAG = b'<w:pict points="' + b"0,0 " * 17000 + b'"/>'
_PAGE_FIELD = (
    b'<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> PAGE </w:instrText></w:r>'
    b'<w:r><w:fldChar w:fldCharType="end"/></w:r>'
)


def _ids(data: bytes, skips: dict[str, int] | None = None) -> list[str]:
    found = heuristics.ooxml_structure_findings(Path("word/document.xml"), data, None, skips)
    return [item.rule_id for item in found]


@pytest.mark.parametrize(
    ("part", "reason"),
    [
        (_OPEN + _PAGE + _LONG_TAG + _CLOSE, "long_tag"),
        (_OPEN.replace(b"?>", b"?><!DOCTYPE w:document>", 1) + _PAGE + _CLOSE, "doctype"),
        (_OPEN + _PAGE, "not_well_formed"),
        (
            _OPEN + b'<w:fldChar w:fldCharType="begin"/>' * 65 + b"<w:instrText/>" + _CLOSE,
            "field_limit",
        ),
    ],
)
def test_an_unread_part_is_counted_under_its_reason(part: bytes, reason: str) -> None:
    skips: dict[str, int] = {}
    assert heuristics.dde_field(part, None, skips) is None
    assert skips == {reason: 1}
    # The reader's answer does not depend on being asked to count.
    assert heuristics.dde_field(part) is None


def test_a_part_over_the_size_bound_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(heuristics, "_FIELD_MAX_PART", 64)
    skips: dict[str, int] = {}
    assert heuristics.dde_field(_OPEN + _PAGE + _CLOSE, None, skips) is None
    assert skips == {"part_size": 1}


def test_a_part_the_reader_reads_or_never_opens_is_not_counted() -> None:
    skips: dict[str, int] = {}
    assert heuristics.dde_field(_OPEN + _PAGE + _CLOSE, None, skips) is False
    assert heuristics.dde_field(_OPEN + _DDE + _CLOSE, None, skips) is True
    # No field element, and text that opens with no tag: neither is a part the reader skips.
    assert heuristics.dde_field(_OPEN + _LONG_TAG + _CLOSE, None, skips) is False
    assert heuristics.dde_field(b"notes on fldSimple and instrText\n", None, skips) is False
    assert skips == {}


def test_a_simple_dde_field_in_an_unread_part_is_held() -> None:
    skips: dict[str, int] = {}
    assert _ids(_OPEN + _DDE + _LONG_TAG + _CLOSE, skips) == ["heuristic_ooxml_dde"]
    assert skips == {"long_tag": 1}
    assert _ids(_OPEN + _PAGE + _LONG_TAG + _CLOSE) == []
    doctype = _OPEN.replace(b"?>", b"?><!DOCTYPE w:document>", 1)
    assert _ids(doctype + _DDE + _CLOSE) == ["heuristic_ooxml_dde"]
    assert _ids(doctype + _PAGE + _CLOSE) == []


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
    assert _ids(_OPEN + benign + _PAGE_FIELD + _CLOSE) == []


def test_an_unread_part_keeps_the_letters_anywhere() -> None:
    # Nothing read this part's fields, so the test stays as wide as it was.
    shaded = b'<w:shd w:val="clear" w:fill="B6DDE8"/>'
    assert _ids(_OPEN + shaded + _PAGE_FIELD + _LONG_TAG + _CLOSE) == ["heuristic_ooxml_dde"]
    assert _ids(_OPEN + shaded + _PAGE + _LONG_TAG + _CLOSE) == ["heuristic_ooxml_dde"]
    assert _ids(_OPEN + shaded + _PAGE_FIELD + _CLOSE) == []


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
    assert _ids(part) == ["heuristic_ooxml_dde"]


def test_the_scan_record_counts_the_unread_part(rules_copy: Path, tmp_path: Path) -> None:
    held = scan_bytes(samples.word_dde_long_tag_field(), name="report.docx", rules_dir=rules_copy)
    assert held.verdict.value == "block"
    assert {item.rule_id for item in held.findings} == {"heuristic_ooxml_dde"}
    assert held.office_field_skips == {"long_tag": 1}
    compact = compact_report(held)
    assert compact["office_field_skips"] == {"long_tag": 1}
    sarif_path, _ = write_reports(tmp_path, held)
    run = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]
    assert run["properties"]["office_field_skips"] == {"long_tag": 1}

    twin = scan_bytes(samples.word_page_shaded_table(), name="report.docx", rules_dir=rules_copy)
    assert twin.verdict.value == "clean" and twin.findings == []
    assert twin.office_field_skips == {}
    # Absent when nothing was skipped, as web_json_skips is.
    assert "office_field_skips" not in compact_report(twin)
