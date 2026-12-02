# `agent-strict`: hold a unit a reader did not finish (2026-12-02)

Source: `main` at `aaeeaeb`, branch `claude/strict-coverage-policy`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. This is decision 2, part two,
of the owner's December 1 decisions on [#376](https://github.com/cgfixit/yara-gate/issues/376):
"a per-reader coverage field ... plus an opt-in strict policy that holds a file whose relevant
structure was not inspected". Part one, the field, is the
[reader coverage record](2026-12-02-reader-coverage.md).

## What the policy does

`ScanPolicy.agent_strict` (`--policy agent-strict`):

- holds what `agent-ingest` holds: an advisory verdict becomes block, with `policy_reason`
  `agent-strict holds advisory and note findings`;
- holds a **clean** scan whose `coverage` records any state but `inspected`, as block with
  `policy_reason` `agent-strict holds a unit a reader did not finish` (exit 1);
- leaves a block verdict and an `incomplete` scan as they are: incomplete still takes
  precedence.

Chosen on a stated assumption, since the decision names the hold and not its form: a fourth
policy built on `agent-ingest`, rather than a flag that modifies the other three, because the
policy contract already keys `policy_reason`, intake folders, `rescan`, and `replay` on one
policy name. Any state but `inspected` holds: `unsupported`, `budget`, and `parse_failed` all
mean bytes were scanned only as written. The three existing policies, their verdicts, and
their exit codes do not change.

The CLI (`scan`, `watch`, `rescan`), `replay` (whose read rule for it is a complete clean
record, as for `agent-ingest`), the two integration examples, and the live demo accept it.
`release` does not: only an `agent-document` hold is releasable. The demo catalog, the
conformance kit, and the Pages recordings keep the three policies: no catalog input leaves a
reader unfinished, so under `agent-strict` each would record what it records under
`agent-ingest`, and `tests/test_policies.py` checks the recordings for that.

## Verified by running the code

| Input | `default` | `agent-ingest` | `agent-document` | `agent-strict` |
| --- | --- | --- | --- | --- |
| Plain text | clean, 0 | clean, 0 | clean, 0 | clean, 0 |
| A lone override phrase (a note) | advisory, 0 | block, 1 | advisory, 0 | block, 1 (`holds advisory and note findings`) |
| Mail whose part is UTF-8 (`mail: inspected`) | clean, 0 | clean, 0 | clean, 0 | clean, 0 |
| Mail whose part names charset `x-nonesuch` (`mail: unsupported`) | clean, 0 | clean, 0 | clean, 0 | **block, 1** (`holds a unit a reader did not finish`) |
| A PDF with a corrupt Flate stream (`pdf-stream: parse_failed`) | clean, 0 | clean, 0 | clean, 0 | **block, 1** |
| The same mail with an override phrase after it | advisory, 0 | block, 1 | advisory, 0 | block, 1 (`holds advisory and note findings`) |

`tests/test_policies.py` adds these: 8 passed, and the three that use `agent-strict` fail on
`aaeeaeb`.

**Intake, resubmission, rescan, replay.** In a disposable gate home, the `x-nonesuch` mail
dropped into the inbox and scanned under each policy in turn (`agent-ingest`, `agent-strict`,
`agent-document`, `agent-strict`, `default`) moved `clean/` → `blocked/` → `clean/` →
`blocked/` → `clean/`, exit 0 / 1 / 0 / 1 / 0, the identical bytes each time. A copy admitted
under `agent-ingest` and then `rescan --policy agent-strict` was withdrawn to `blocked/`
(`newly_held: 1`; `--dry-run` first reported the same and moved nothing). `replay
--policy agent-strict` on a two-line capture proposed `admit` for a plain sentence and `hold`
for the mail; under `agent-ingest` it proposed `admit` for both.

## Measured on benign files

| Corpus | Files | `agent-ingest` holds | `agent-strict` holds | Added by `agent-strict` |
| --- | ---: | ---: | ---: | ---: |
| `measure_precision.py` (synthetic, run by CI) | 328 | 4 | 4 | 0 |
| The corpus of the [reader coverage record](2026-12-02-reader-coverage.md) | 6,159 | | | **0** |

On the 6,159 files the count was taken from a scan with the encrypted OpenDocument record
([that record](2026-12-02-opendocument-encrypted-coverage.md), a separate change) applied, so
it covers both changes together. Twenty-four files report a gap: 17 `archive: parse_failed`
and seven `opendocument: unsupported`. Sixteen are already `incomplete` (`archive unreadable
or encrypted`), and `agent-ingest` already holds the other eight through a finding:
LibreOffice's `ole2.odt` through `heuristic_odf_oleobject`, the seven encrypted packages
through `filetype_mismatch_unknown`. So on
these corpora `agent-strict` holds nothing `agent-ingest` does not. That says the gaps the
readers record are rare in these files, not that the policy is free on other traffic: no mail
archive or large PDF set was scanned, and the PDF sample is thin: six files hold a filtered
PDF stream (two PDFs, and four Office or OpenDocument files with a PDF inside), all
`inspected`.

| Check | Command | Result |
| --- | --- | --- |
| Library, CLI, encodings | `docs/research/probe_rule_coverage.py --verify` | exit 0 |
| Conformance | `uv run yara-gate conform` | `CONFORM PASS: 141 fixtures, 423 checks, 0 changed verdicts, 0 changed findings` |
| Benign corpus | `docs/verification/measure_precision.py --fail-over` | 1 / 4 / 4 / 4 of 328 (`default`, `agent-ingest`, `agent-document`, `agent-strict`) |
| Text controls | `docs/verification/check_text_controls.py` | passed (466 files) |
| Focused tests | `pytest tests/test_policies.py tests/test_coverage.py tests/test_demo.py tests/test_pages_build.py tests/test_pages_deploy.py tests/test_replay.py tests/test_report.py tests/test_conform.py tests/test_pre_read_hook.py`, then `tests/test_sync_folder_gate.py` | 156 passed, 34 passed |
| Lint and types | `ruff check`, `ruff format --check`, `mypy --strict src scripts` | pass |

## Demo and Pages

In Chromium against `yara-gate demo` on loopback with a disposable rules copy: the policy
menu offers "Pipeline that reads only what was read · agent-strict" with its help text; the
pasted `x-nonesuch` mail gave "BLOCK · Exit 1 · agent-strict", "Hold before agent access",
the reason line, and the coverage warning; a plain sentence gave clean, exit 0; "Run every
pair" under `agent-strict` gave 139 of 139 results as expected, with no row marked as
differing. The Pages page gains an "Only what was read" card in its integration guide; at a
390-pixel width it has no horizontal scroll. No console error on either page. The recordings
are unchanged.

## Limits

- Holding on a coverage gap is only as broad as `coverage`: five readers report it
  (archive, mail, Office, OpenDocument once the separate change merges, and PDF streams).
  A reader that does not report cannot be held on.
- `agent-strict` holds are not releasable; a reviewed release applies to `agent-document`
  only.
- No production traffic was measured. The benign count above is from installed files and
  office-suite test corpora.
