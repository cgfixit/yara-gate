# `coverage`: an encrypted OpenDocument member (2026-12-02)

Source: `main` at `aaeeaeb`, branch `claude/blissful-wright-qcskug`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. LibreOffice 24.2 was the
reader. The lead is the Limits section of the [reader coverage record](2026-12-02-reader-coverage.md):
the HTML, JSON, RTF, and OpenDocument readers and the Office macro and field readers did not
report coverage.

## Which of those readers stop silently

Each was read in source and, where a stop looked silent, run on `aaeeaeb`.

| Reader | Where it stops | Result |
| --- | --- | --- |
| RTF (`rtftext.rtf_texts`) | Every stop raises `ContentLimit` | Already `incomplete`; nothing to record |
| Office macros (`heuristics.office_findings`) | olevba fails on a file that claims no VBA project | Not a gap: a compound file always claims one (and fails as `office parse error`), and a zip without `vbaProject` holds no macros to read |
| Word fields (`heuristics.dde_field`) | expat fails on a part that declares no WordprocessingML namespace | Not a gap: a part that declares it is already `incomplete` (`word field part unread`); one that does not holds no Word field |
| Notebook, web JSON, MCP, Keras JSON | The JSON does not parse | Not a gap: Jupyter, a browser, or the client rejects the same file |
| HTML hidden text (`htmlhidden.html_hidden_texts`) | Past 500 levels, 400,000 tags, a misnesting past 64, an `mglyph`, or an XML document, it stops judging what is hidden | **Dropped.** A hidden override phrase after 600 nested `div`s, after an `mglyph`, and in an `.xhtml` file still held under `agent-ingest` through `agent_hidden_html` and `agent_prompt_injection_phrases`: losing track removes the `heuristic_hidden_text` label, not the detection |
| OpenDocument packages | A member the manifest marks encrypted | **Verified gap**, below |

## The gap on the base revision

Seven files in LibreOffice's own test folders list `manifest:encryption-data` in
`META-INF/manifest.xml`: `password.ods`, `passwordOld.ods`, `passwordWrongSHA.ods`,
`sha1_correct.odt`, `sha1_wrong.odt`, `tdf133771.odt` (every content part encrypted), and
`fdo68983.odt` (only `Basic/Library1/Module1.xml`, a password-protected macro module). On
`aaeeaeb` each scanned **advisory under `default`**, block under both agent policies, with one
finding, `filetype_mismatch_unknown`: the ciphertext of a member named `.xml` does not sniff
as XML. An encrypted PDF or Office file is `incomplete` (`encrypted pdf`,
`encrypted office file`); an encrypted OpenDocument file was reported as a file type mismatch,
and `coverage` said `archive: inspected` only.

LibreOffice 24.2 (`soffice --headless --convert-to txt`) converted none of the first six
without the password. It converted `fdo68983.odt`, whose text is not encrypted.

## The change

- `models.CoverageReader.opendocument`.
- `content._cover_manifest`: when a zip that lists `META-INF/manifest.xml` yields that
  member, the manifest is read through `utf8_xml` and `plain_xml` (no entity expansion), and
  the package is `inspected`, or `unsupported` when an `encryption-data` element remains. A
  comment or CDATA section that names the element is removed first, as an XML parser does.
- The live demo and the Pages replay say "No reader that reports coverage applied to this
  input" instead of naming four readers.

No verdict, finding, severity, or exit code reads the field.

## Verified by running the code

| Input | LibreOffice 24.2 | `coverage` on the branch |
| --- | --- | --- |
| `samples.odt_picture_part()` | opens it | `archive: inspected 1`, `opendocument: inspected 1` |
| The same, with `<!-- <manifest:encryption-data/> -->` in the manifest | opens it | `opendocument: inspected 1` |
| `sha1_correct.odt` | asks for the password, converts nothing | `opendocument: unsupported 1` |

`tests/test_coverage.py` adds four cases (a package, an encrypted member, the element in a
comment and in CDATA, and a manifest-only zip): 17 passed, and the four fail on `aaeeaeb`.

**Differential.** 6,159 files (the corpus of the [reader coverage record](2026-12-02-reader-coverage.md)
less pytest temporary files that no longer exist) scanned under all three policies with the
base and the branch source, comparing verdict, incomplete reason, and each finding's rule id,
severity, view, member path, offset, and length: **0 scans changed**. `coverage` changed in
1,013 files: 1,005 gained `opendocument: inspected 1`, one holding two packages
`inspected 2`, and the seven files above `opendocument: unsupported 1`.

**Cost.** A package whose manifest is 4 MiB of comments, of CDATA sections, of file entries,
or one unclosed tag scanned in 1.21 s, 1.50 s, 1.04 s, and 0.61 s, against 1.06 s, 1.36 s,
1.04 s, and 0.62 s on the base; each stayed clean.

| Check | Command | Result |
| --- | --- | --- |
| Library, CLI, encodings | `docs/research/probe_rule_coverage.py --verify` | exit 0 |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (121 rules)` |
| Known gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0 |
| Worst case | `docs/verification/check_worst_case_timing.py` | `PASS: 109 adversarial inputs, each exactly 4 MiB` |
| Benign corpus | `docs/verification/measure_precision.py --fail-over` | unchanged: 1 / 4 / 4 of 328 |
| Conformance | `uv run yara-gate conform` | `CONFORM PASS: 141 fixtures, 423 checks, 0 changed verdicts, 0 changed findings` |
| Text controls | `docs/verification/check_text_controls.py` | passed (466 files) |
| Focused tests | `pytest tests/test_pages_build.py tests/test_pages_deploy.py tests/test_demo.py tests/test_report.py tests/test_coverage.py` | 64 passed |
| Lint and types | `ruff check`, `ruff format --check`, `mypy --strict src scripts` | pass |

## Demo and Pages

`web-demo/recordings.json` was re-recorded (140 scenarios × 3 policies). Against `main`'s
recordings the only differences are `coverage.opendocument: {"inspected": 1}` on
`odt_ole_object_part` and `odt_picture_part` under each policy; `--baseline` refused on
exactly those six paths before the re-recording. `odt_span_override` has no manifest and
reports `archive` only.

In Chromium, the built replay showed "Reader coverage: archive: inspected 1; opendocument:
inspected 1" for both `.odt` scenarios, the live `yara-gate demo` returned the same field for
both catalog samples with unchanged verdicts (clean, and advisory / block), and a pasted
plain sentence showed the new empty text. No console error on either page.

## Limits

- The record is per package and comes from the manifest. A zip with no
  `META-INF/manifest.xml` is not recorded, even when it holds `content.xml`.
- An encrypted package is still not `incomplete`. Moving it there, as an encrypted PDF or
  Office file is, would take seven files here from exit 0 to exit 2 under `default`: a scan
  that fails closed where it passed. The [backlog](../research/detection-backlog.md) row
  leaves that to the maintainer.
- The HTML hidden-text reader's stops are not recorded (dropped above), nor are the readers
  whose stops already make the scan `incomplete`.
- The PDF sample is thinner than in the reader coverage record: the two `scan.pdf` copies
  that reported `pdf-stream: unsupported` lived in pytest temporary folders that no longer
  exist.
