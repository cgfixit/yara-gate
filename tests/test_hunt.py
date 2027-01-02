import io
import re
import shutil
import zipfile
from pathlib import Path

import pytest
import yara_x

from yara_gate.hunt import hunt
from yara_gate.models import Verdict
from yara_gate.quarantine import GatePaths, process_inbox_file
from yara_gate.rules import _count_rules, compile_sources, promote
from yara_gate.samples import eicar_bytes
from yara_gate.scanner import scan_file


def test_hunt_on_confirmed_eicar(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    assert blocked.verdict is Verdict.block
    scope = tmp_path / "scope"
    scope.mkdir()
    (scope / "copy.com").write_bytes(eicar_bytes())
    (scope / "ok.txt").write_text("ordinary notes about a meeting\n", encoding="utf-8")
    rule_path, hits = hunt(
        home,
        blocked.sha256,
        reason="selftest confirmed eicar",
        scope=scope,
        rules_dir=rules_copy,
    )
    text = rule_path.read_text(encoding="utf-8")
    assert 'status = "candidate"' in text
    assert any(path.name == "copy.com" for path in hits)
    assert all(path.name != "ok.txt" for path in hits)
    _rules, _skipped, error, _compiled, _skip = compile_sources(rules_copy)
    assert error is None
    copy = tmp_path / "again.com"
    copy.write_bytes(eicar_bytes())
    before = scan_file(copy, rules_dir=rules_copy)
    assert all(not item.rule_id.startswith("hunt_") for item in before.findings)
    promote(blocked.sha256[:12], rules_copy)
    after = scan_file(copy, rules_dir=rules_copy)
    hunt_hits = [item for item in after.findings if item.rule_id.startswith("hunt_")]
    assert hunt_hits
    assert hunt_hits[0].severity.value == "block"


def test_hunt_does_not_write_a_candidate_over_a_promoted_rule(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    scope = tmp_path / "scope"
    scope.mkdir()

    def again() -> Path:
        return hunt(
            home, blocked.sha256, reason="confirmed test file", scope=scope, rules_dir=rules_copy
        )[0]

    rule_path = again()
    # A second hunt before promotion rewrites the candidate.
    assert again() == rule_path
    promote(blocked.sha256[:12], rules_copy)
    promoted = rule_path.read_text(encoding="utf-8")
    assert 'status = "promoted"' in promoted and 'verdict_on_match = "block"' in promoted
    with pytest.raises(RuntimeError, match="already promoted"):
        again()
    assert rule_path.read_text(encoding="utf-8") == promoted


def test_hunt_rejects_traversal_sha(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    digest = "b" * 64
    escaped = home.clean / digest
    escaped.mkdir(parents=True)
    (escaped / "note.txt").write_text("not in blocked\n", encoding="utf-8")
    try:
        hunt(home, f"../clean/{digest}", reason="confirmed", scope=tmp_path, rules_dir=rules_copy)
    except ValueError as exc:
        assert str(exc) == "invalid sha256"
    else:
        raise AssertionError("traversal sha was accepted")
    assert (escaped / "note.txt").is_file()


def test_hunt_rejects_non_hex_sha(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    try:
        hunt(home, "not-a-sha", reason="confirmed", scope=tmp_path, rules_dir=rules_copy)
    except ValueError as exc:
        assert str(exc) == "invalid sha256"
    else:
        raise AssertionError("non-hex sha was accepted")


def test_hunt_persists_reason_and_scope_in_meta(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    scope = tmp_path / "scope"
    scope.mkdir()
    rule_path, _hits = hunt(
        home,
        blocked.sha256,
        reason='quoted "marker"\nsecond line',
        scope=scope,
        rules_dir=rules_copy,
        confirmed_by="reviewer",
    )
    text = rule_path.read_text(encoding="utf-8")
    assert 'reason = "quoted \\"marker\\" second line"' in text
    assert f'confirmed_sha256 = "{blocked.sha256}"' in text
    assert f'scope = "{scope}"' in text
    assert 'confirmed_by = "reviewer"' in text
    assert 'created = "' in text
    assert "\nsecond line" not in text


def test_hunt_meta_truncates_before_escaping(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    scope = tmp_path / "scope"
    scope.mkdir()
    cases = (
        (("a" * 299) + "\\", ("a" * 299) + "\\\\"),
        ('say "hello"\nnext line\x01', 'say \\"hello\\" next line'),
        ("déjà vu — 東京", "déjà vu — 東京"),
    )
    for reason, expected in cases:
        rule_path, _hits = hunt(
            home,
            blocked.sha256,
            reason=reason,
            scope=scope,
            rules_dir=rules_copy,
        )
        text = rule_path.read_text(encoding="utf-8")
        yara_x.compile(text)
        assert f'reason = "{expected}"' in text
        assert "\x01" not in text


def test_all_local_rules_have_required_meta() -> None:
    required = {"author", "description", "severity", "verdict_on_match", "reference"}
    root = Path(__file__).resolve().parents[1] / "rules" / "local"
    rule = re.compile(
        r"(?ms)^(?:(?:private|global)\s+)*rule\s+(\w+)[^{]*\{\s*meta:(.*?)^\s*(?:strings|condition):"
    )
    checked = 0
    for path in sorted(root.glob("*.yar")):
        text = path.read_text(encoding="utf-8")
        if 'status = "candidate"' in text:
            continue
        # Every rule in the file, not only the first: a file may hold several.
        blocks = rule.findall(text)
        assert len(blocks) == _count_rules([(path, text)]), path.name
        for name, meta in blocks:
            pairs = dict(re.findall(r'(?m)^\s*(\w+)\s*=\s*"([^"]*)"', meta))
            missing = required - pairs.keys()
            assert not missing, (path.name, name)
            assert pairs["severity"] == pairs["verdict_on_match"], (path.name, name)
            checked += 1
    assert checked > 50


def test_hunt_candidate_zero_hits_on_grown_benign_corpus(tmp_path: Path, rules_copy: Path) -> None:
    benign = tmp_path / "benign"
    shutil.copytree(Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "benign", benign)
    (benign / "note.pdf").write_bytes(
        b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
    )
    document = io.BytesIO()
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types></Types>")
        archive.writestr("word/document.xml", "<w:document><w:t>hello notes</w:t></w:document>")
    (benign / "note.docx").write_bytes(document.getvalue())
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    scope = tmp_path / "scope"
    scope.mkdir()
    rule_path, hits = hunt(
        home,
        blocked.sha256,
        reason="synthetic eicar",
        scope=scope,
        rules_dir=rules_copy,
        benign_dir=benign,
    )
    assert rule_path.is_file()
    assert hits == []
    assert (benign / "long.md").is_file()
    assert (benign / "note.pdf").is_file()
    assert (benign / "note.docx").is_file()


def test_hunt_requires_a_reason_and_a_blocked_file(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    with pytest.raises(ValueError, match="^reason is required$"):
        hunt(home, "a" * 64, reason="   ", scope=tmp_path, rules_dir=rules_copy)
    # A digest nothing was blocked under, and one that is not a digest at all.
    with pytest.raises(FileNotFoundError):
        hunt(home, "a" * 64, reason="confirmed", scope=tmp_path, rules_dir=rules_copy)
    with pytest.raises(ValueError, match="^invalid sha256$"):
        hunt(home, "../" + "a" * 61, reason="confirmed", scope=tmp_path, rules_dir=rules_copy)
    assert list((rules_copy / "local").glob("hunt_*.yar")) == []


def test_hunt_prints_a_hit_name_that_cannot_control_the_terminal(
    tmp_path: Path, rules_copy: Path
) -> None:
    from typer.testing import CliRunner

    from yara_gate.cli import _printable, app

    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / "eicar.com"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    scope = tmp_path / "scope"
    scope.mkdir()
    # Clear the screen, set the window title, return to the line start, start a second line,
    # and reverse the reading order: each is a name a POSIX file system accepts.
    hostile = "a\x1b[2J\x1b]0;title\x07b\rc\nd\u202ee.com"
    (scope / hostile).write_bytes(eicar_bytes())
    (scope / "caf\u00e9 notes.com").write_bytes(eicar_bytes())
    args = ["hunt", "--confirmed", blocked.sha256, "--reason", "confirmed", "--scope", str(scope)]
    result = CliRunner().invoke(app, [*args, "--home", str(home.root), "--rules", str(rules_copy)])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0].endswith("hits=2")
    assert len(lines) == 3
    assert not any(ord(char) < 32 or char in "\x7f\u202e" for line in lines for char in line)
    assert str(scope / "a\\x1b[2J\\x1b]0;title\\x07b\\rc\\nd\\u202ee.com") in lines
    # Text that controls nothing is printed as it is, accents and backslashes included.
    assert str(scope / "caf\u00e9 notes.com") in lines
    assert _printable("C:\\Users\\a\\b.txt") == "C:\\Users\\a\\b.txt"
    assert _printable("bad\udcff.txt") == "bad\\udcff.txt"


@pytest.mark.parametrize("stray", [False, True])
def test_hunt_reads_dotfiles_in_the_slot_and_the_scope(
    tmp_path: Path, rules_copy: Path, stray: bool
) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    src = home.inbox / ".envrc"
    src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, src, rules_dir=rules_copy)
    assert blocked.verdict is Verdict.block
    if stray:
        (home.blocked / blocked.sha256 / ".DS_Store").write_bytes(b"finder metadata")
    scope = tmp_path / "scope"
    scope.mkdir()
    (scope / ".envrc").write_bytes(eicar_bytes())
    (scope / ".profile").write_text("ordinary notes about a meeting\n", encoding="utf-8")
    _, hits = hunt(home, blocked.sha256, reason="confirmed", scope=scope, rules_dir=rules_copy)
    assert hits == [scope / ".envrc"]


def test_hunt_refuses_a_slot_without_the_confirmed_bytes(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    digest = "c" * 64
    slot = home.blocked / digest
    slot.mkdir(parents=True)
    (slot / ".DS_Store").write_bytes(b"distinctive finder metadata left behind")
    with pytest.raises(FileNotFoundError):
        hunt(home, digest, reason="confirmed", scope=tmp_path, rules_dir=rules_copy)
    assert list((rules_copy / "local").glob("hunt_*.yar")) == []
