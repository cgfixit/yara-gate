---
name: verify-intake-disposition
description: Check yara-gate inbox disposition with TLC and a real intake replay. Use when a change touches quarantine intake, report writing, relocation, crash recovery, or the promise that a file reaches clean/ only after a complete admit and a written report.
---

# Verify inbox disposition

A file dropped in the inbox must not reach `clean/` unless the scan finished as a complete admit and the report was written first. Incomplete scans stay in `quarantine/`. Blocked scans go to `blocked/`. Downstream readers only see `clean/`.

This skill checks that promise. It does not scan untrusted samples for detection coverage. Drive the CLI with [`verify-yara-gate`](../verify-yara-gate/SKILL.md) when you need the user path.

## When a change needs this check

Run it after editing `src/yara_gate/quarantine.py` functions `intake`, `process_inbox_file`, `_finish_pending_intake`, or `_relocate`, or `write_reports` in `report.py` on the intake path. Also run it when a change alters which verdict lands in `clean/`, `blocked/`, or `quarantine/`.

Covered code at the sync commit below:

- `src/yara_gate/quarantine.py`: `intake`, `process_inbox_file`, `_finish_pending_intake`, `_relocate`
- `src/yara_gate/report.py`: `write_reports` as called from `_finish_pending_intake`

Sync commit: `05e85b5c69f5d226eab2967e6b30cfccd0aa4ef1`. Move this forward only after you confirm the model still describes the code at the new commit.

## What is checked

The model is [`docs/verification/intake_model/Intake.tla`](../../../docs/verification/intake_model/Intake.tla). One digest moves `inbox` → `quarantine`, takes a post-policy verdict, writes the report, relocates, and clears the pending marker as separate steps. It also models a crash at any in-flight step, restart recovery (including clearing a stale marker after relocation), and one identical-byte resubmission that pulls an earlier `clean/` or `blocked/` copy back through `quarantine/`. `Broken = TRUE` lets relocation skip writing a current report.

Invariants, in the operator's words:

- A copy in `clean/` has a report on disk with a complete `clean` or `advisory` verdict, as the policy left it.
- A copy in `blocked/` has a report on disk with a `block` verdict.
- An `incomplete` report never leaves a settled copy outside `quarantine/`.
- Nothing reaches `clean/` or `blocked/` without a report.
- A settled intake (marker cleared) always has a report on disk.

Bounds and assumptions: the TLC model tracks one digest across at most one resubmission, with verdicts chosen from `{clean, advisory, block, incomplete}`. It does not cover two concurrent submitters (serialized by `.intake.lock`), a changing source stamp, Windows `O_NOFOLLOW`, watch locking, or reviewed release. The replay covers single-drop policies, resubmission with broken rules, crash before relocation, crash after relocation before marker cleanup, recovery of an incomplete scan, failed report write (`ENOSPC`), and report privacy (no leaked payload bytes). The rest stays with the tests and [`verify-yara-gate`](../verify-yara-gate/SKILL.md).

TLC 1.7.4 (pinned by SHA-256, cached under `yara-gate-tlc` so `rules install` cannot delete it) checks every reachable state of that model. The same command then replays the real `process_inbox_file` and `drain_inbox` on inert showcase fixtures in a disposable home.

## Run

From the repository root, with the locked environment:

```sh
uv run python docs/verification/intake_model/check_intake.py
```

The first run downloads the pinned TLC 1.7.4 jar into `platformdirs.user_cache_dir("yara-gate-tlc")` (a cache name the product's `_clear_cache` does not delete) and verifies its SHA-256 before running Java, unless `TLA2TOOLS` names a local jar. `TLA2TOOLS` is operator-trusted and is not hashed. Java must be on `PATH`. Pass `--skip-download` to refuse the network. The download is HTTPS-only, including redirects, and is capped at 8 MiB.

A pass prints `INTAKE MODEL PASS`. The honest config must report `No error has been found`. The broken config must report an invariant violation. The replay must place `plain` in `clean/`, default `advisory` in `clean/`, `json_depth` in `quarantine/`, and `advisory` under `agent-ingest` in `blocked/`, each in exactly one slot with a matching JSON report and no leftover pending marker. Resubmitting the same bytes after the rules no longer compile must pull the earlier `clean/` copy back, update the report to `incomplete`, and leave the copy only in `quarantine/`. Crashing after `write_reports` must leave the copy in `quarantine/` with its report and pending marker; crashing after `_relocate` must leave `clean/` intact and clear the marker on recovery; recovery after a crash on an incomplete scan must leave that copy in `quarantine/`. A failed report write must not admit a copy and must leave the pending marker.

Read a TLC counterexample with the pstack `/statechart` skill. Draw `Intake.tla` with that skill when you need the chart.

## If the check fails

1. Replay the TLC path against `quarantine.py`. If a step cannot happen in the code, the model is wrong. Fix the model, not the product, unless the user asked for a product change.
2. If every step can happen, the code broke the promise. Report the path in the code's words. Do not weaken an invariant to make TLC pass.
3. If the replay fails and TLC passed, the model no longer describes the code. Update the model from the code, then rerun.

## Show the check can fail

`IntakeBroken.cfg` sets `Broken = TRUE`. The checker runs that config and requires TLC to fail. After a model edit, keep that step. A check you have never seen fail proves nothing.

## Out of scope

Detection rules, reader views, Pages recordings, and ScanPool liveness. Pool liveness has its own model at `docs/verification/scan_pool_model/Pool.tla`. This skill does not change product code.
