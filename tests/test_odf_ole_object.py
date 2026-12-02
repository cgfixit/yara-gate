"""A compound file an OpenDocument file embeds is an OLE object, in a package or written flat."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from yara_gate import heuristics, samples
from yara_gate.content import Budget, ContentUnit, content_units, odf_flat_object
from yara_gate.filetype import Package
from yara_gate.models import ScanPolicy, exit_code
from yara_gate.samples import _stored_zip
from yara_gate.scanner import scan_bytes

_OLE = samples.extracted_ole_object()
_MANIFEST = ("META-INF/manifest.xml", b"<manifest:manifest/>")
_RULE = "heuristic_odf_oleobject"
_ODF = frozenset({Package.ODF})


def _ids(data: bytes, package: frozenset[Package] = frozenset()) -> list[str]:
    return [item.rule_id for item in heuristics.odf_object_findings(data, package)]


def _kinds(data: bytes) -> dict[str, frozenset[Package]]:
    units = content_units(ContentUnit("report.odt", data), Budget(float("inf")))
    return {unit.name: unit.package for unit in units}


def _flat(object_bytes: bytes, prefix: str = "draw", wrap: bool = False) -> bytes:
    encoded = (base64.encodebytes if wrap else base64.b64encode)(object_bytes).decode()
    return (
        f'<office:document xmlns:office="o" xmlns:{prefix}="d"><{prefix}:object-ole>\n  '
        f"<office:binary-data>{encoded}</office:binary-data></{prefix}:object-ole>"
        "</office:document>"
    ).encode()


def test_a_compound_file_in_an_odf_package_is_an_object_under_any_name() -> None:
    assert _ids(_OLE, _ODF) == [_RULE]
    assert _ids(_OLE) == []
    assert _ids(_OLE, frozenset({Package.OPC})) == []
    assert _ids(b"\x89PNG\r\n\x1a\n", _ODF) == []


def _flat_ids(data: bytes) -> list[str]:
    return [item.rule_id for item in odf_flat_object(data, Budget(float("inf")))]


def test_a_flat_object_is_read_from_its_base64() -> None:
    assert _flat_ids(_flat(_OLE)) == [_RULE]
    assert _flat_ids(_flat(_OLE, prefix="q", wrap=True)) == [_RULE]
    assert _flat_ids(_flat(b"\x89PNG\r\n\x1a\n" + bytes(40))) == []
    prose = b"draw:object-ole holds office:binary-data <!-- the object -->, base64 encoded."
    assert _flat_ids(prose) == []
    # The package test is a separate check and reads no flat XML.
    assert _ids(_flat(_OLE)) == []


@pytest.mark.parametrize(
    "spelling",
    ["comment between", "CDATA", "comment in the base64", "processing instruction", "UTF-16"],
)
def test_a_flat_object_is_read_as_an_xml_parser_reads_it(spelling: str) -> None:
    # LibreOffice 24.2 imported the object from each of these spellings of ole2.fodt.
    encoded = base64.encodebytes(_OLE).decode()
    between, inner = "", encoded
    if spelling == "comment between":
        between = "<!-- embedded -->"
    elif spelling == "CDATA":
        inner = f"<![CDATA[{encoded}]]>"
    elif spelling == "comment in the base64":
        inner = encoded[:6] + "<!--x-->" + encoded[6:]
    elif spelling == "processing instruction":
        between = "<?note x?>"
    text = (
        '<office:document xmlns:office="o" xmlns:draw="d"><draw:object-ole>'
        f"{between}<office:binary-data>{inner}</office:binary-data></draw:object-ole>"
        "</office:document>"
    )
    data = b"\xff\xfe" + text.encode("utf-16-le") if spelling == "UTF-16" else text.encode()
    assert _flat_ids(data) == [_RULE]


def test_a_member_knows_which_packages_its_zip_follows() -> None:
    package = _stored_zip((_MANIFEST, ("Pictures/chart.dat", _OLE)))
    assert _kinds(package)["Pictures/chart.dat"] == _ODF
    # LibreOffice imports no object from a zip without the manifest, mimetype or not.
    bare = _stored_zip((("mimetype", b"application/vnd.oasis.opendocument.text"), ("a", _OLE)))
    assert _kinds(bare)["a"] == frozenset()
    both = _stored_zip((_MANIFEST, ("[Content_Types].xml", b"<Types/>"), ("a", _OLE)))
    assert _kinds(both)["a"] == frozenset({Package.ODF, Package.OPC})


@pytest.mark.parametrize("policy", list(ScanPolicy))
def test_the_object_is_reported_and_the_picture_is_clean(
    rules_copy: Path, policy: ScanPolicy
) -> None:
    held = scan_bytes(
        samples.odt_ole_object_part(), name="report.odt", rules_dir=rules_copy, policy=policy
    )
    assert [(item.rule_id, item.severity.value) for item in held.findings] == [(_RULE, "advisory")]
    expected = ("advisory", 0) if policy is ScanPolicy.default else ("block", 1)
    assert (held.verdict.value, exit_code(held)) == expected

    twin = scan_bytes(
        samples.odt_picture_part(), name="report.odt", rules_dir=rules_copy, policy=policy
    )
    assert (twin.verdict.value, twin.findings, twin.incomplete_reason) == ("clean", [], None)
