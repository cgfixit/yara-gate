"""A compound file a package holds is an OLE object whatever its part is called."""

from __future__ import annotations

from pathlib import Path

import pytest

from yara_gate import heuristics, samples
from yara_gate.content import Budget, ContentUnit, content_units
from yara_gate.filetype import Package
from yara_gate.models import ScanPolicy, exit_code
from yara_gate.samples import _stored_zip
from yara_gate.scanner import scan_bytes

_OLE = samples.extracted_ole_object()
_TYPES = ("[Content_Types].xml", b"<Types/>")
_RULE = "heuristic_ooxml_oleobject"


def _ids(name: str, data: bytes, *, package: bool) -> list[str]:
    kinds = frozenset({Package.OPC}) if package else frozenset[Package]()
    found, _ = heuristics.ooxml_structure_findings(Path(name), data, package=kinds)
    return [item.rule_id for item in found]


def _flags(data: bytes) -> dict[str, bool]:
    units = content_units(ContentUnit("report.docx", data), Budget(float("inf")))
    return {unit.name: Package.OPC in unit.package for unit in units}


@pytest.mark.parametrize(
    "name",
    [
        "word/media/image2.dat",
        "word/embeddings/Microsoft_Office_Excel_97-2003_Worksheet1.xls",
        "xl/embeddings/attachment1.cbn",
        "customXml/item9.xml",
    ],
)
def test_a_compound_file_in_a_package_is_an_ole_object_under_any_name(name: str) -> None:
    assert _ids(name, _OLE, package=True) == [_RULE]
    assert _ids(name, _OLE, package=False) == []


def test_the_package_test_reads_bytes_not_names() -> None:
    # A picture, XML, and an empty part are no compound file.
    assert _ids("word/media/image2.dat", b"\x89PNG\r\n\x1a\n", package=True) == []
    assert _ids("word/document.xml", b"<w:document/>", package=True) == []
    assert _ids("word/media/image2.dat", b"", package=True) == []
    # The macro project is a compound file with its own finding, reported once.
    assert _ids("word/vbaProject.bin", _OLE, package=True) == ["heuristic_ooxml_vba"]
    # Outside a package an embeddings folder decides, and elsewhere the name with the bytes.
    assert _ids("oleObject1.bin", _OLE, package=False) == [_RULE]
    assert _ids("word/embeddings/oleObject1.bin", b"embed", package=False) == [_RULE]
    assert _ids("popupmenu/oleobject.xml", b"<menu/>", package=False) == []
    # That menu file gzipped, and an icon, are not text and embed nothing.
    assert _ids("popupmenu/oleobject.xml.gz", b"\x1f\x8b\x08\x00", package=False) == []
    assert _ids("oleobject-icon.png", b"\x89PNG\r\n\x1a\n\x00", package=False) == []


def test_a_member_knows_whether_its_own_zip_is_a_package() -> None:
    plain = _stored_zip((("notes.txt", b"minutes"), ("old.doc", _OLE)))
    assert _flags(plain) == {"notes.txt": False, "old.doc": False, "report.docx": False}

    package = _stored_zip((_TYPES, ("word/media/image2.dat", _OLE)))
    assert _flags(package) == {
        "[Content_Types].xml": True,
        "word/media/image2.dat": True,
        "report.docx": False,
    }
    # LibreOffice opens only the exact name; the comparison still ignores case.
    lower = _stored_zip((("[content_types].xml", b"<Types/>"), ("a.dat", _OLE)))
    assert _flags(lower)["a.dat"] is True
    # A folder of that name is no package.
    assert _flags(_stored_zip((("x/[Content_Types].xml", b"<Types/>"), ("a.dat", _OLE)))) == {
        "x/[Content_Types].xml": False,
        "a.dat": False,
        "report.docx": False,
    }

    # Each zip answers for its own members: a package inside an archive, and an archive
    # inside a package.
    outer = _flags(_stored_zip((("mail/report.docx", package), ("mail/old.doc", _OLE))))
    assert outer["word/media/image2.dat"] is True
    assert outer["mail/old.doc"] is False
    inner = _flags(_stored_zip((_TYPES, ("attached.zip", plain))))
    assert inner["attached.zip"] is True
    assert inner["old.doc"] is False


@pytest.mark.parametrize("policy", list(ScanPolicy))
def test_the_object_is_reported_and_the_picture_is_clean(
    rules_copy: Path, policy: ScanPolicy
) -> None:
    held = scan_bytes(
        samples.word_ole_object_part(), name="report.docx", rules_dir=rules_copy, policy=policy
    )
    assert [(item.rule_id, item.severity.value) for item in held.findings] == [(_RULE, "advisory")]
    assert held.findings[0].member_path == ["zip:5"]
    expected = ("advisory", 0) if policy is ScanPolicy.default else ("block", 1)
    assert (held.verdict.value, exit_code(held)) == expected

    twin = scan_bytes(
        samples.word_picture_part(), name="report.docx", rules_dir=rules_copy, policy=policy
    )
    assert (twin.verdict.value, twin.findings, twin.incomplete_reason) == ("clean", [], None)

    # The same compound file beside other attachments in a zip that is no package.
    plain = _stored_zip((("notes.txt", b"minutes of the review"), ("word/media/image2.dat", _OLE)))
    loose = scan_bytes(plain, name="attachments.zip", rules_dir=rules_copy, policy=policy)
    assert (loose.verdict.value, loose.findings) == ("clean", [])
