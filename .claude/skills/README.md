# Claude Code skills for yara-gate

Five skills for working on this tree in Claude Code. Each is a slash command under its own
name, and each has a shorter command in [`../commands/`](../commands/) that reads the skill's
file and follows it. [AGENTS.md](../../AGENTS.md) holds the contracts; a skill restates none of
them and loses to it wherever the two differ.

| Skill | Short command | Starts | Use it for |
| --- | --- | --- | --- |
| [`yara-gate-optimize`](yara-gate-optimize/SKILL.md) | `/optimize [focus]` | Only when you type it | An improvement pass: prove problems on the base revision, fix the smallest whole thing, hand back draft pull requests with evidence |
| [`yara-gate-dep-sync`](yara-gate-dep-sync/SKILL.md) | `/dep-sync [scope]` | When typed, or when a request is about dependencies | The state of `uv.lock`, the engine, pinned Actions, Dependabot pull requests, and vendor pins; reports before it changes a lock |
| [`yara-gate-detection-research`](yara-gate-detection-research/SKILL.md) | `/detection-research [lead]` | When typed, or when a request is about a detection lead | One lead from primary source to a recorded result: caught, fixed, left open, or declined |
| [`verify-yara-gate`](verify-yara-gate/SKILL.md) | `/verify [feature or change]` | When typed, or when a request is to verify, smoke-test, or screenshot the app | Drive the CLI, the loopback workbench, and the Pages replay against a disposable rules copy and home, following [its feature map](verify-yara-gate/features/README.md), and keep the evidence in `.verify/` |
| [`verify-intake-disposition`](verify-intake-disposition/SKILL.md) | `/formal-verify [change]` | When typed, or when a change touches inbox intake or relocation | Check that a file reaches `clean/` only after a complete admit and a written report, with TLC and a real intake replay |

Four of them carry scripts. The first two only read the checkout and write nothing outside a
temporary directory; the others run the app or the model checker:

- [`yara-gate-dep-sync/scripts/dep_state.py`](yara-gate-dep-sync/scripts/dep_state.py) prints
  the dependency state and exits 1 when two files that must agree do not.
- [`yara-gate-detection-research/scripts/probe_candidate.py`](yara-gate-detection-research/scripts/probe_candidate.py)
  scans inert candidate files beside a caught control with a disposable copy of the rules.
- [`verify-yara-gate/scripts/verify_run.py`](verify-yara-gate/scripts/verify_run.py) starts,
  checks, and stops one run (rules copy, gate home, demo, Pages preview, watcher) and writes
  its evidence to the git-ignored `.verify/`; [`browser.cjs`](verify-yara-gate/scripts/browser.cjs)
  drives a 127.0.0.1 page in headless Chromium and refuses any other host.
- [`docs/verification/intake_model/check_intake.py`](../../docs/verification/intake_model/check_intake.py)
  runs TLC on the intake model, then replays real inbox disposition.

No skill here declares `allowed-tools`, so none widens what a session may do without asking.

The skills under [`.agents/skills/`](../../.agents/skills/) are the ones other agent runtimes
load. `yara-gate-optimize` is the Claude Code successor to `yara-gate-optimizer` there; the
runtime-verify, invariant-guard, rule-authoring, and demo-evidence skills have no copy here, and
a Claude session can read them as documents.
