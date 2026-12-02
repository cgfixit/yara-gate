# `coverage`: what each reader inspected and where it stopped (2026-12-02)

Source: `main` at `e57ed12`, branch `claude/coverage-field`. Linux x86_64, Python 3.12.3,
YARA-X 1.24.0, 89 compiled local rules, no vendor packs. The lead is finding 3 of
[#376](https://github.com/cgfixit/yara-gate/issues/376), decision 2 of the owner's December 1
decisions: a per-reader coverage field first, an opt-in strict policy in a later change.

## The problem on the base revision

A reader that gave up on part of its input left the same record as one that read it and found
nothing. A read-only inventory of `content.py`, `heuristics.py`, and the PDF, OpenDocument,
RTF, and HTML readers listed about forty places where a reader stops. Most make the scan
`incomplete` or are already counted (`pdf_content_unread`, `web_json_skips`). The rest are
silent. **Verified** on `e57ed12` for the ones this change records:

| Reader | Where | What happened |
| --- | --- | --- |
| archive | `content._trailing_zip` | A zip end record in the last 64 KiB that `zipfile` does not open: the bytes stay one unit |
| archive | `content._unlisted_zip_entries` | An entry no directory lists whose data does not inflate is skipped |
| mail | `content._mime_header_block` | A header block that runs past 64 KiB: the message is not opened |
| mail | `content._mime_codec` | A part in a charset with no codec is scanned as written |
| mail | `content._mime_newly_read` | A UTF-16 or UTF-32 part that does not decode is dropped |
| office | `content._root_roles`, `_held_roles` | A root written through entities past the entity limit loses its role, so no Office reader takes the part |
| pdf-stream | `content._inflate` | A corrupt or truncated Flate stream gives partial bytes or none, with no label |
| pdf-stream | `content._pdf_stream_decode` | A filter with no decoder, or LZW or RunLength past its cap, is labelled only when the stream is page content (`pdf_content_unread`) |

Not recorded in this change, on purpose: an earlier zip end record that does not open and a
local header with another method, which stray signatures inside ordinary member data would
also trip; the Office field and macro readers (`dde_field`, olevba), which report through
`heuristics` and need their own plumbing; and the HTML, JSON, RTF, and OpenDocument readers.
They are listed under Limits for a later change.

## The change

- `models.CoverageReader` (`archive`, `mail`, `office`, `pdf-stream`) and
  `models.CoverageState` (`inspected`, `unsupported`, `budget`, `parse_failed`) are the only
  names the field can hold.
- `content.Budget.cover(reader, state, key)` records the state of one unit for one reader.
  The key is the unit's member path: the scanner sets it for each unit it reads, and the
  container readers name their own unit. A unit keeps the worst state it reached, so a reader
  called for it twice, or a PDF with one corrupt stream among many, is one unit in one state.
- `ScanResult.coverage` and the JSON report's `coverage` hold units per reader and state. A
  reader that applied to no unit is absent. SARIF carries it in `runs[0].properties`, as it
  does every compact field.
- The live demo shows "Reader coverage" and warns when a reader did not finish. The Pages
  builder reviews the field (known readers and states, positive counts) and the page shows it
  in "Coverage & provenance".

The field records and decides nothing: no verdict, finding, severity, or exit code reads it.

## Verified by running the code

| Input | `coverage` |
| --- | --- |
| Plain text | `{}` |
| A Word package (`samples.word_picture_part`) | `archive: inspected 1`, `office: inspected 1` |
| A zip | `archive: inspected 1` |
| A zip whose directory is broken (already `incomplete`) | `archive: parse_failed 1` |
| A PDF stream that inflates / is corrupt / has a `JBIG2Decode` filter | `pdf-stream`: `inspected 1` / `parse_failed 1` / `unsupported 1` |
| Mail / a part in charset `x-nonesuch` / a header block past 64 KiB | `mail`: `inspected 1` / `unsupported 1` / `budget 1` |
| 9,000 lines of YAML `key: value` (past 64 KiB, not mail) | `{}` |

Each is a case in `tests/test_coverage.py` (13 passed), with the worst-state rule and a
corrupt PDF that stays clean, findingless, and complete under all three policies.

| Check | Command | Result |
| --- | --- | --- |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (120 rules)` |
| Library, CLI, encodings | `docs/research/probe_rule_coverage.py --verify` | passed, no failures |
| Benign corpus | `docs/verification/measure_precision.py --fail-over` | unchanged: default 1/328, both agent policies 4/328, all in `windows/` |
| Known gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0 |
| Worst case | `docs/verification/check_worst_case_timing.py` | `PASS: 109 adversarial inputs, each exactly 4 MiB` |
| Rule lint | `docs/verification/lint_rules.py` | `local rules compiled and linted (89)` |
| Conformance | `uv run yara-gate conform` | `CONFORM PASS: 139 fixtures, 417 checks, 0 changed verdicts, 0 changed findings`; the manifest records no `coverage`, so it is unchanged |
| Focused tests | `pytest tests/test_coverage.py tests/test_demo.py tests/test_pages_build.py tests/test_pages_deploy.py tests/test_report.py tests/test_replay.py tests/test_conform.py` | 124 passed |
| Lint and types | `ruff check`, `ruff format --check`, `mypy --strict src scripts` | pass |

**Differential.** 6,157 files scanned under all three policies with the base and the branch
source (the corpus of the [inline content record](2026-12-01-word-inline-content.md), Apache
POI, python-docx, and installed files, plus LibreOffice's Word and OpenDocument test folders),
comparing verdict, incomplete reason, and each finding's rule id, severity, view, member path,
offset, and length: **0 scans changed**, and the 88 incomplete scans are the same in both.
On the branch, 3,185 of those files report coverage: `archive: inspected` 3,244 units,
`office: inspected` 4,861, `pdf-stream: inspected` 4, and `archive: parse_failed` in 17
files. 16 of the 17 were already incomplete (POI fuzzer cases and truncated packages); the one
complete scan is LibreOffice's `ole2.odt`, whose embedded object is a compound file with an
Office package inside it: a zip end record no zip reader opens, which the scanner does not
read. One file, `tdf136551.ods`, timed out under the default policy only, in both base and
branch, while the machine was loaded; its `coverage` there is `{}`, because the archive never
finished.

The 58 PDFs installed on the machine, scanned the same way: 0 scans changed. Only two hold a
Flate stream; four report `pdf-stream`, two `inspected` and two `unsupported` (copies of one
`scan.pdf`, already advisory through `pdf_content_unread`). That is a thin PDF sample.

## Demo and Pages

`web-demo/recordings.json` was re-recorded from real scans (140 scenarios × 3 policies, after `main` gained #389's pair).
Compared with `main`'s recordings with `coverage` set aside, every record is identical. With
it: 33 scenarios show `archive: inspected`, 25 `office: inspected`, 2 `mail: inspected`, and
none shows a gap: the catalog has no input a reader stops on. The deploy gate compares
`coverage` as an outcome, so a later change to it needs a reviewed commit.

In Chromium:

- The built Pages replay showed "Reader coverage: archive: inspected 1; office: inspected 1"
  for `word_ole_object_part`, with no console error.
- The live `yara-gate demo` on loopback, with a disposable rules copy, returned `coverage`
  in each catalog response (`word_picture_part` and `word_ole_object_part`: archive and
  office inspected; `odt_span_override`: archive inspected only) with unchanged verdicts.
- A pasted message whose part names charset `x-nonesuch` scanned clean with "Reader
  coverage: mail: unsupported 1" and the warning "A reader did not finish part of this input
  (mail). Those bytes were still scanned as written".

## Limits

- Four readers report. HTML, JSON, RTF, OpenDocument text, the Office field and macro
  readers, and the decoded-text views do not; an `.odt` shows `archive` only.
- `inspected` means the reader ran to the end of a unit, not that it read every construct:
  the readers' documented boundaries ([limits](../rules.md#limits)) still apply.
- A zip end record in a non-zip file that happens to hold those four bytes in its last
  64 KiB is reported as an archive `parse_failed`.
- The opt-in strict policy that would hold on these states is the next change; nothing holds
  on them yet.
