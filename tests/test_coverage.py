"""A scan reports, per reader, how it left each unit. Only ``agent-strict`` acts on that record."""

from __future__ import annotations

import io
import time
import zipfile
import zlib
from pathlib import Path

import pytest

from yara_gate import samples
from yara_gate.content import Budget
from yara_gate.models import CoverageReader, CoverageState
from yara_gate.report import compact_report
from yara_gate.scanner import scan_bytes


def _zip(*members: tuple[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
    return out.getvalue()


def _pdf(dictionary: bytes, stream: bytes) -> bytes:
    return (
        b"%PDF-1.4\n1 0 obj\n<<"
        + dictionary
        + b"/Length %d>>\nstream\n" % len(stream)
        + stream
        + b"\nendstream\nendobj\ntrailer<<>>\n%%EOF\n"
    )


def _odf(manifest_entries: bytes, *, content: bytes = b"") -> bytes:
    """An OpenDocument text package whose manifest lists ``content.xml`` with
    ``manifest_entries`` inside its file entry."""
    manifest = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n<manifest:manifest '
        b'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" '
        b'manifest:version="1.3"><manifest:file-entry manifest:full-path="/" '
        b'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml">'
        + manifest_entries
        + b"</manifest:file-entry></manifest:manifest>"
    )
    return _zip(
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content or b'<?xml version="1.0"?><office:document-content/>'),
        ("META-INF/manifest.xml", manifest),
    )


# What LibreOffice writes for a password: the member is stored as ciphertext.
_ENCRYPTED_ENTRY = (
    b'<manifest:encryption-data manifest:checksum-type="SHA1/1K" manifest:checksum="AAAA">'
    b'<manifest:algorithm manifest:algorithm-name="Blowfish CFB" '
    b'manifest:initialisation-vector="AAAAAAAAAAA="/></manifest:encryption-data>'
)
_FLATE = zlib.compress(b"BT (Quarterly totals) Tj ET")
_MAIL = (
    b"From: a@example.invalid\r\nTo: b@example.invalid\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n"
    b"Content-Type: text/plain; charset=%s\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    b"aGVsbG8=\r\n--X--\r\n"
)
_PADDED_HEADERS = b"".join(b"X-Pad-%d: %s\r\n" % (n, b"y" * 60) for n in range(1200))

CASES = {
    "plain text": (b"Quarterly totals attached.", "a.txt", {}),
    "Word package": (
        samples.word_picture_part(),
        "r.docx",
        {"archive": {"inspected": 1}, "office": {"inspected": 1}},
    ),
    "zip": (_zip(("a.txt", b"hello")), "a.zip", {"archive": {"inspected": 1}}),
    "zip whose directory is broken": (
        _zip(("a.txt", b"hello" * 100)).replace(b"PK\x01\x02", b"XX\x01\x02"),
        "a.zip",
        {"archive": {"parse_failed": 1}},
    ),
    "PDF stream that inflates": (
        _pdf(b"/Filter/FlateDecode", _FLATE),
        "a.pdf",
        {"pdf-stream": {"inspected": 1}},
    ),
    "PDF stream that is corrupt": (
        _pdf(b"/Filter/FlateDecode", _FLATE[:6] + b"\xff\xff\xff" + _FLATE[9:]),
        "a.pdf",
        {"pdf-stream": {"parse_failed": 1}},
    ),
    "PDF stream with no decoder": (
        _pdf(b"/Filter/JBIG2Decode", b"xyz"),
        "a.pdf",
        {"pdf-stream": {"unsupported": 1}},
    ),
    "mail": (_MAIL % b"utf-8", "m.eml", {"mail": {"inspected": 1}}),
    "mail part in a charset with no codec": (
        _MAIL % b"x-nonesuch",
        "m.eml",
        {"mail": {"unsupported": 1}},
    ),
    "mail header block past 64 KiB": (
        b"From: a@example.invalid\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n"
        + _PADDED_HEADERS
        + b"\r\nbody\r\n",
        "m.eml",
        {"mail": {"budget": 1}},
    ),
    "OpenDocument package": (
        _odf(b""),
        "r.odt",
        {"archive": {"inspected": 1}, "opendocument": {"inspected": 1}},
    ),
    "OpenDocument package with an encrypted member": (
        _odf(_ENCRYPTED_ENTRY, content=bytes(range(256)) * 4),
        "r.odt",
        {"archive": {"inspected": 1}, "opendocument": {"unsupported": 1}},
    ),
    "OpenDocument manifest that names encryption only in a comment": (
        _odf(b"<!-- <manifest:encryption-data/> --><![CDATA[<manifest:encryption-data/>]]>"),
        "r.odt",
        {"archive": {"inspected": 1}, "opendocument": {"inspected": 1}},
    ),
    "zip with a manifest but no OpenDocument mimetype is still a package": (
        _zip(("META-INF/manifest.xml", b"<manifest:manifest/>")),
        "a.zip",
        {"archive": {"inspected": 1}, "opendocument": {"inspected": 1}},
    ),
    "YAML past 64 KiB, which is not mail": (
        b"".join(b"key%d: value\n" % n for n in range(9000)),
        "c.yaml",
        {},
    ),
}


@pytest.mark.parametrize("label", list(CASES))
def test_each_reader_reports_how_it_left_the_unit(label: str, rules_copy: Path) -> None:
    data, name, expected = CASES[label]
    result = scan_bytes(data, name=name, rules_dir=rules_copy, policy="agent-ingest")
    assert result.coverage == expected
    assert compact_report(result)["coverage"] == expected


def test_a_unit_keeps_its_worst_state_once_per_reader() -> None:
    budget = Budget(time.monotonic() + 30)
    budget.unit_key = ("zip:0",)
    budget.cover(CoverageReader.pdf_stream, CoverageState.parse_failed)
    budget.cover(CoverageReader.pdf_stream, CoverageState.inspected)
    budget.cover(CoverageReader.pdf_stream, CoverageState.inspected)
    budget.unit_key = ("zip:1",)
    budget.cover(CoverageReader.pdf_stream, CoverageState.inspected)
    budget.cover(CoverageReader.archive, CoverageState.inspected, ())
    assert budget.coverage() == {
        "archive": {"inspected": 1},
        "pdf-stream": {"inspected": 1, "parse_failed": 1},
    }


def test_a_gap_records_and_decides_nothing(rules_copy: Path) -> None:
    corrupt = _pdf(b"/Filter/FlateDecode", _FLATE[:6] + b"\xff\xff\xff" + _FLATE[9:])
    for policy in ("default", "agent-ingest", "agent-document"):
        result = scan_bytes(corrupt, name="a.pdf", rules_dir=rules_copy, policy=policy)
        assert (result.verdict.value, result.incomplete_reason, result.findings) == (
            "clean",
            None,
            [],
        )


def test_joiner_note_survives_another_members_coverage_gap(rules_copy: Path) -> None:
    corrupt = _pdf(b"/Filter/FlateDecode", _FLATE[:6] + b"\xff\xff\xff" + _FLATE[9:])
    data = _zip(("page.txt", "\U0001f408\u200d\u2b1b".encode()), ("other.pdf", corrupt))
    result = scan_bytes(data, name="pages.zip", rules_dir=rules_copy, policy="agent-ingest")
    assert result.coverage["pdf-stream"] == {"parse_failed": 1}
    assert result.incomplete_reason is None
    assert result.verdict == "block"
    assert [(f.rule_id, f.member_path) for f in result.findings] == [
        ("heuristic_invisible_joiner", ["zip:0"])
    ]
