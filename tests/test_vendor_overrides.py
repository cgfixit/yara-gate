"""The reviewed override list: the only way a vendor rule's match is anything but a block."""

import json
from pathlib import Path

import pytest

from yara_gate.models import Severity, Verdict, exit_code
from yara_gate.scanner import scan_bytes

_WORDS = ("skip", "note", "advisory", "unlisted")
_ENTRY = {
    "rule": "listed_skip",
    "pack": "packa",
    "action": "skip",
    "reviewed": "2026-12-06",
    "reason": "a test entry",
}


def _rules(prefix: str) -> str:
    # Vendor rules carry no verdict_on_match; each matches one marker of its own.
    return "".join(
        f'rule {prefix}_{word} {{ strings: $a = "marker-{word}-7731" condition: $a }}\n'
        for word in _WORDS
    )


@pytest.fixture
def overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "vendor-overrides.json"
    entries = [
        _ENTRY | {"rule": f"listed_{word}", "action": word} for word in ("skip", "note", "advisory")
    ]
    path.write_text(json.dumps({"overrides": entries}), encoding="utf-8")
    monkeypatch.setattr("yara_gate.rules.vendor_overrides_path", lambda: path)
    return path


@pytest.fixture
def vendor_tree(rules_copy: Path) -> Path:
    # Two packs hold the same rules under the same names; the list names only the first.
    for pack in ("packa", "packb"):
        (rules_copy / "vendor" / pack).mkdir()
        (rules_copy / "vendor" / pack / "rules.yar").write_text(_rules("listed"), encoding="utf-8")
    # A local rule with a listed name: the list reaches vendor rules only.
    (rules_copy / "local" / "zz_named.yar").write_text(
        'rule listed_skip { strings: $a = "marker-local-7731" condition: $a }\n',
        encoding="utf-8",
    )
    return rules_copy


def _severities(root: Path, word: str) -> list[Severity]:
    text = f"some text marker-{word}-7731 here".encode()
    result = scan_bytes(text, name="n.txt", rules_dir=root)
    assert result.incomplete_reason is None
    assert {f.rule_id for f in result.findings} <= {f"listed_{word}", "listed_skip"}
    return sorted((f.severity for f in result.findings), key=lambda severity: severity.value)


def test_a_listed_rule_takes_its_action_only_in_the_pack_that_names_it(
    overrides: Path, vendor_tree: Path
) -> None:
    # The copy in the pack the list does not name blocks in every case.
    assert _severities(vendor_tree, "skip") == [Severity.block]
    assert _severities(vendor_tree, "note") == [Severity.block, Severity.note]
    assert _severities(vendor_tree, "advisory") == [Severity.advisory, Severity.block]


def test_vendor_metadata_survives_another_preparation(
    overrides: Path, vendor_tree: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yara_gate import scanner
    from yara_gate.rules import PreparedRules, prepare_ruleset

    other = tmp_path / "other"
    (other / "local").mkdir(parents=True)
    (other / "local" / "other.yar").write_text("rule other { condition: false }")

    def prepare_both(root: Path) -> PreparedRules:
        first = prepare_ruleset(root)
        assert prepare_ruleset(other).digest != first.digest
        return first

    monkeypatch.setattr(scanner, "prepare_ruleset", prepare_both)
    assert _severities(vendor_tree, "note") == [Severity.block, Severity.note]
    assert _severities(vendor_tree, "skip") == [Severity.block]


def test_an_unlisted_vendor_rule_and_a_local_rule_block(overrides: Path, vendor_tree: Path) -> None:
    assert _severities(vendor_tree, "unlisted") == [Severity.block, Severity.block]
    # The local rule has a listed name and no pack, so the list does not reach it.
    assert _severities(vendor_tree, "local") == [Severity.block]


def test_without_the_list_every_vendor_rule_blocks(overrides: Path, vendor_tree: Path) -> None:
    overrides.unlink()
    assert _severities(vendor_tree, "skip") == [Severity.block, Severity.block]


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '{"overrides": [{"rule": "listed_skip"}]}',
        json.dumps({"overrides": [_ENTRY | {"action": "block"}]}),
        json.dumps({"overrides": [{k: v for k, v in _ENTRY.items() if k != "reason"}]}),
    ],
    ids=["not-json", "not-an-object", "one-key", "action-outside-the-three", "no-reason"],
)
def test_a_malformed_list_makes_every_scan_incomplete(
    overrides: Path, rules_copy: Path, text: str
) -> None:
    # Held even where no vendor rule is loaded: the list is read before any rule decides.
    overrides.write_text(text, encoding="utf-8")
    result = scan_bytes(b"nothing here\n", name="n.txt", rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "invalid vendor-overrides.json"
    assert exit_code(result) == 2


def test_a_malformed_list_keeps_a_vendor_match_from_deciding(
    overrides: Path, vendor_tree: Path
) -> None:
    overrides.write_text("{not json", encoding="utf-8")
    result = scan_bytes(b"marker-unlisted-7731", name="n.txt", rules_dir=vendor_tree)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "invalid vendor-overrides.json"


def test_the_list_is_part_of_the_ruleset_digest(overrides: Path, vendor_tree: Path) -> None:
    before = scan_bytes(b"nothing here\n", name="n.txt", rules_dir=vendor_tree).ruleset_sha256
    entries = json.loads(overrides.read_text(encoding="utf-8"))["overrides"][:1]
    overrides.write_text(json.dumps({"overrides": entries}), encoding="utf-8")
    after = scan_bytes(b"nothing here\n", name="n.txt", rules_dir=vendor_tree).ruleset_sha256
    assert before != after
    # With one entry left, the note rule is back to a block.
    assert _severities(vendor_tree, "note") == [Severity.block, Severity.block]
