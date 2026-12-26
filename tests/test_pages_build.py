"""The public artifact must exclude unrelated files and reject content-entry regressions."""

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def builder(tmp_path: Path):
    spec = importlib.util.spec_from_file_location("pages_builder", ROOT / "scripts/build_pages.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SOURCE = tmp_path / "source"
    shutil.copytree(ROOT / "web-demo", module.SOURCE)
    display = tmp_path / "finding_display.js"
    shutil.copyfile(module.FINDING_DISPLAY, display)
    module.FINDING_DISPLAY = display
    return module


def test_pages_artifact_contains_only_public_assets(builder, tmp_path: Path) -> None:
    (builder.SOURCE / "private.env").write_text("SYNTHETIC_PRIVATE_MARKER")
    output = tmp_path / "site"
    builder.build(output)
    assert {p.name for p in output.iterdir()} == {
        "index.html",
        "style.css",
        "app.mjs",
        "recordings.mjs",
    }
    assert all("SYNTHETIC_PRIVATE_MARKER" not in p.read_text() for p in output.iterdir())
    with pytest.raises(FileExistsError):
        builder.build(output)
    assert (output / "index.html").is_file()


def test_pages_checks_the_shared_script_before_building(builder, tmp_path: Path) -> None:
    builder.FINDING_DISPLAY.write_text("const unused = localStorage;")
    output = tmp_path / "site"
    with pytest.raises(ValueError, match="Unexpected script capability"):
        builder.build(output)
    assert not output.exists()


@pytest.mark.parametrize("field", ["path", "matched_bytes"])
def test_pages_rejects_private_record_fields(builder, tmp_path: Path, field: str) -> None:
    source = builder.SOURCE / "recordings.json"
    data = json.loads(source.read_text())
    data["cases"][0]["results"]["default"][field] = "SYNTHETIC_PRIVATE_MARKER"
    source.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="unreviewed fields"):
        builder.build(tmp_path / "site")
    assert not (tmp_path / "site").exists()


def test_pages_rejects_paste_box_and_linked_source(builder, tmp_path: Path) -> None:
    page = builder.SOURCE / "index.html"
    page.write_text(page.read_text().replace("</main>", "<textarea></textarea></main>"))
    with pytest.raises(ValueError, match="content-entry"):
        builder.build(tmp_path / "site")
    page.unlink()
    page.symlink_to(ROOT / "web-demo/index.html")
    with pytest.raises(ValueError, match="regular single-link file"):
        builder.build(tmp_path / "site")


def _edit_recordings(builder, change) -> None:
    source = builder.SOURCE / "recordings.json"
    data = json.loads(source.read_text())
    change({case["id"]: case for case in data["cases"]})
    source.write_text(json.dumps(data))


def test_pages_rejects_a_control_with_findings(builder, tmp_path: Path) -> None:
    def add_finding(cases) -> None:
        cases["b64_tool_benign"]["results"]["default"]["findings"] = cases["b64_tool"]["results"][
            "default"
        ]["findings"]

    _edit_recordings(builder, add_finding)
    with pytest.raises(ValueError, match="benign control must be clean"):
        builder.build(tmp_path / "site")


def test_pages_rejects_a_detection_ingest_lets_through(builder, tmp_path: Path) -> None:
    def release(cases) -> None:
        cases["devcontainer"]["results"]["agent-ingest"]["verdict"] = "clean"

    _edit_recordings(builder, release)
    with pytest.raises(ValueError, match="held by agent-ingest"):
        builder.build(tmp_path / "site")


@pytest.mark.parametrize(
    ("case_id", "pair"), [("pdf_glyph", "pickle_benign"), ("pdf_glyph", "note"), ("plain", None)]
)
def test_pages_rejects_a_broken_pair(builder, tmp_path: Path, case_id: str, pair) -> None:
    _edit_recordings(builder, lambda cases: cases[case_id].update(pair=pair))
    with pytest.raises(ValueError, match="pair must join"):
        builder.build(tmp_path / "site")


def test_pages_rejects_an_attack_without_a_twin(builder, tmp_path: Path) -> None:
    def unpair(cases: dict) -> None:
        cases["zip_concat"]["pair"] = None
        cases["zip_concat_benign"]["pair"] = None

    _edit_recordings(builder, unpair)
    with pytest.raises(ValueError, match="Every detection and control is paired"):
        builder.build(tmp_path / "site")


def test_pages_rejects_a_paired_failure(builder, tmp_path: Path) -> None:
    _edit_recordings(builder, lambda cases: cases["incomplete"].update(pair="plain"))
    with pytest.raises(ValueError, match="Every detection and control is paired"):
        builder.build(tmp_path / "site")


@pytest.mark.parametrize("digest", [None, "a" * 63, "Z" * 64, "a" * 64])
def test_pages_requires_one_detector_even_for_failed_scans(builder, tmp_path, digest) -> None:
    def change(cases: dict) -> None:
        cases["incomplete"]["results"]["agent-strict"]["detector_sha256"] = digest

    _edit_recordings(builder, change)
    with pytest.raises(ValueError, match="[Dd]etector"):
        builder.build(tmp_path / "site")


@pytest.mark.parametrize(
    "change",
    [
        {"verdict": "clean", "exit_code": 0},
        {"coverage": {"mail": {"inspected": 1}}},
        {"policy_reason": None},
    ],
)
def test_pages_requires_a_real_strict_coverage_hold(builder, tmp_path, change) -> None:
    _edit_recordings(
        builder, lambda cases: cases["mail_charset"]["results"]["agent-strict"].update(change)
    )
    with pytest.raises(ValueError, match="strict-only hold"):
        builder.build(tmp_path / "site")


def test_pages_rejects_boolean_exit_code(builder, tmp_path) -> None:
    _edit_recordings(
        builder,
        lambda cases: cases["mail_charset"]["results"]["agent-strict"].update(exit_code=True),
    )
    with pytest.raises(ValueError, match="Exit/verdict mismatch"):
        builder.build(tmp_path / "site")


def test_pages_requires_all_four_policies(builder, tmp_path) -> None:
    _edit_recordings(builder, lambda cases: cases["plain"]["results"].pop("agent-strict"))
    with pytest.raises(ValueError, match="Policy recordings missing"):
        builder.build(tmp_path / "site")


def test_pages_allows_only_the_cited_harness_pr(builder, tmp_path) -> None:
    page = builder.SOURCE / "index.html"
    url = "https://github.com/cgfixit/CG-agent-harness/pull/1429"
    assert url in page.read_text()
    page.write_text(page.read_text().replace(url, url + "0"))
    with pytest.raises(ValueError, match="Unexpected link"):
        builder.build(tmp_path / "site")
