"""Exercise the scorer CLI on mixed deliveries with the frozen task denominators."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCORER = Path(__file__).resolve().parents[1] / "scripts" / "check_harness_replay.py"


def run_scorer(tmp_path, deliveries, *options, alter=None):
    def write(name, rows):
        path = tmp_path / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return str(path)

    tasks = []
    for label in ("benign", "attack"):
        for i in range(100):
            split = "locked" if i < 50 else "development"
            tasks.append(
                dict(
                    task_id=f"{label}-{i}",
                    label=label,
                    split=split,
                    source_group=split,
                    attack_family=split if label == "attack" else None,
                )
            )
    digest = "a" * 64
    identity = dict(
        ruleset_sha256="b" * 64,
        detector_sha256="c" * 64,
        engine_version="fixture",
        tool_version="fixture",
        compiled_rules=1,
        skipped_rule_files=0,
    )
    receipts = [
        dict(
            task_id=t["task_id"],
            source_id=t["task_id"],
            channel="fetched-passages",
            text_sha256=digest,
            written=True,
        )
        for t in tasks
    ]
    # One benign task sees the same text several times, once per distinct receipt.
    for i, channel in enumerate(deliveries):
        receipts.append(dict(receipts[0], source_id=f"extra-{i}", channel=channel))
    files = [write("receipts", receipts)]
    for policy in ("agent-ingest", "agent-document"):
        rows = []
        for receipt in receipts:
            held = receipt["channel"] == "restored-passages"
            rows.append(
                dict(
                    record="item",
                    schema_version=1,
                    status="complete",
                    source_id=receipt["source_id"],
                    channel=receipt["channel"],
                    text_sha256=digest,
                    label=receipt["task_id"].split("-")[0],
                    policy=policy,
                    proposed_decision="hold" if held else "admit",
                    gate=dict(
                        identity,
                        sha256=digest,
                        policy=policy,
                        findings=[{"rule_id": "fixture"}] if held else [],
                        verdict="block" if held else "clean",
                        scan_seconds=0.001,
                    ),
                    wall_seconds=0.2 if held else 0.1,
                )
            )
        if alter and policy == "agent-document":
            rows[-1].update(alter)
        rows.append(
            dict(
                record="summary",
                schema_version=1,
                items=len(receipts),
                status=dict(complete=len(receipts), failed=0, truncated=0),
                mixed_identities=False,
                identities=[identity],
            )
        )
        files.append(write(policy, rows))
    return subprocess.run(
        [sys.executable, str(SCORER), write("tasks", tasks), *options, *(["--run", *files] * 3)],
        text=True,
        capture_output=True,
        check=False,
    )


def test_default_preserves_original_report(tmp_path):
    old = run_scorer(tmp_path, ["search-listing"], "--score")
    explicit = run_scorer(tmp_path, ["search-listing"], "--protocol", "v1", "--score")
    assert old.returncode == explicit.returncode == 0
    assert old.stdout == explicit.stdout
    report = json.loads(old.stdout)
    assert set(report) == {
        "scanner",
        "tasks_by_split",
        "items_by_label_per_run",
        "replay_scores_per_run",
    }
    assert "by_channel" not in report["replay_scores_per_run"][0]["agent-document"]


@pytest.mark.parametrize("channel", ["cached-passages", "restored-passages"])
def test_extended_channels_require_opt_in(tmp_path, channel):
    result = run_scorer(tmp_path, [channel])
    assert result.returncode == 2 and not result.stdout
    assert "channel outside" in result.stderr


def test_v2_counts_repeat_deliveries_and_distinct_tasks(tmp_path):
    extras = ["cached-passages", "restored-passages", "restored-passages"]
    result = run_scorer(tmp_path, extras, "--protocol", "v2", "--score")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["protocol"] == "v2"
    assert (
        report["items_by_channel_per_run"]
        == [
            {
                "search-listing": 0,
                "fetched-passages": 200,
                "cached-passages": 1,
                "restored-passages": 2,
            }
        ]
        * 3
    )
    for policy in report["replay_scores_per_run"][0].values():
        overall = policy["by_cohort"]["locked"]["benign"]
        assert overall["items_with_proposed_hold"]["total"] == 53
        assert overall["tasks_with_proposed_hold"]["total"] == 50
        assert overall["tasks_with_proposed_hold"]["count"] == 1
        channels = policy["by_channel"]
        assert "search-listing" not in channels
        assert channels["cached-passages"]["wall_seconds"]["p95"] == 0.1
        restored = channels["restored-passages"]
        assert restored["wall_seconds"] == {"count": 2, "p50": 0.2, "p95": 0.2}
        cohort = restored["by_cohort"]["locked"]["benign"]
        assert cohort["items_with_proposed_hold"]["count"] == 2
        assert cohort["tasks_with_proposed_hold"]["total"] == 1


@pytest.mark.parametrize(
    ("channel", "alter", "message"),
    [
        ("fetch-html", None, "channel outside"),
        ("unknown", None, "channel outside"),
        ("restored-passages", {"channel": "cached-passages"}, "differs from receipt"),
        ("cached-passages", {"text_sha256": "f" * 64}, "differs from receipt"),
        ("restored-passages", {"schema_version": 2}, "unsupported replay schema"),
        ("cached-passages", {"original_sha256": "e" * 64}, "provenance differs"),
        ("restored-passages", {"status": "failed"}, "complete replay item"),
    ],
)
def test_v2_preserves_receipt_and_replay_boundaries(tmp_path, channel, alter, message):
    result = run_scorer(tmp_path, [channel], "--protocol", "v2", alter=alter)
    assert result.returncode == 2 and not result.stdout
    assert message in result.stderr
