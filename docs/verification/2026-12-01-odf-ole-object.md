# `heuristic_odf_oleobject`: an OLE object an OpenDocument file embeds (2026-12-01)

Source: `main` at `e57ed12`, branch `claude/odf-oleobject`. Linux x86_64, Python 3.12.3,
YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Reader: LibreOffice 24.2.7.2
(headless). The lead is the backlog row left open by the
[OOXML object record](2026-12-01-ooxml-ole-object-by-content.md): "The same embedded object in
an OpenDocument file, or in a single-file (Flat OPC) Word document, is reported by nothing".
The owner chose a new rule id, advisory, as decision 1 on
[#376](https://github.com/cgfixit/yara-gate/issues/376#issuecomment-7324721195).

## On the base revision

**Verified** with `scan_bytes` and a disposable copy of `rules/local`. Files from LibreOffice
`core` (`sw/qa/extras/htmlexport/data`, `sw/qa/extras/odfimport/data`,
`sd/qa/unit/data/odp`), each holding a compound file as a package member:

| File | Member | default / agent-ingest / agent-document |
| --- | --- | --- |
| `ole2.odt` | `Object 1` | clean / clean / clean |
| `tdf109228.odt` | `Obj100` | clean / clean / clean |
| `tdf169952_multiple_OLEs.odp` | `Object 1`, `Object 2`, `Object 3` | clean / clean / clean |
| `ole2.fodt` (LibreOffice's flat export of `ole2.odt`) | base64 in `draw:object-ole` | clean / clean / clean |

**Verified with the reader.** LibreOffice 24.2 converted each to `.docx` with the object as
`word/embeddings/*` (`unzip -l | grep -c embeddings/`). Variants of `ole2.odt`, with the
member and its references renamed or a part dropped:

| Variant | Object imported |
| --- | --- |
| as written | yes |
| member renamed `Obj5`, `photo.png`, `Pictures/photo.png` | yes, each |
| no `mimetype` member | yes |
| no `META-INF/manifest.xml` | no |
| neither | no |

So the reference, not the member's name, decides, and the manifest is the part LibreOffice
needs. A flat `.fodt` carries the object as `<draw:object-ole><office:binary-data>`, the base64
of the compound file, and LibreOffice imported it.

**Flat OPC.** A Flat OPC file built from POI's `drawing.docx` (every part as `pkg:part`, the
object as `pkg:binaryData`) was opened by LibreOffice 24.2 as plain text: its `.odt` export
had one large paragraph and no object. No Flat OPC sample turned up in POI, python-docx, or
LibreOffice's Word test folders. No reader here shows such an object, so this change does not
read Flat OPC; the backlog row says so.

## The change

- `filetype.Package` names the packaging conventions a zip follows by the part it lists:
  `OPC` for `[Content_Types].xml`, `ODF` for `META-INF/manifest.xml`. `ContentUnit.package`,
  which was a boolean meaning OPC, is now the set of them, and the heuristics take that set.
  A zip that lists both gets both checks.
- `heuristics.odf_object_findings` reports `heuristic_odf_oleobject`, advisory, for a compound
  file that is a member of an `ODF` package, under any name, and for a compound file written
  as base64 inside `object-ole` (any prefix) in any unit: a flat file, or `content.xml`. It
  decodes the first twelve base64 characters and checks the compound-file signature.
- `heuristic_ooxml_oleobject` is unchanged in meaning: the `OPC` test reads the same set.

## After the change

| Case | default / agent-ingest / agent-document |
| --- | --- |
| The four files above, and the renamed variants | advisory / block / block, `heuristic_odf_oleobject` |
| Base64 wrapped at 76 columns, under prefixes `q:` and `x:` | advisory / block / block |
| Compound file in a zip with `mimetype` and no manifest (LibreOffice imports nothing) | clean / clean / clean |
| EPUB-like zip (`mimetype`, `META-INF/container.xml`) holding a compound file | clean / clean / clean |
| Plain zip, `notes.txt` and `old.doc` | clean / clean / clean |
| Flat file whose `object-ole` holds a PNG's base64 | clean / clean / clean |
| Prose naming `draw:object-ole` and `office:binary-data` | clean / clean / clean |

The severities match `heuristic_ooxml_oleobject`: advisory, so `agent-ingest` and
`agent-document` hold the file and the default policy admits it with the advisory.

**Benign count.** LibreOffice's charts, formulas, and drawings are its own XML subdocuments
(`Object 1/content.xml`), not compound files. In the 1,012 OpenDocument packages of the
LibreOffice folders above (plus `sw/qa/extras/odfexport/data` and `sw/qa/core/data/odt`), 12
hold a compound file, and each is a file written to test OLE objects (`ole2.odt`,
`pdf-ole.odt`, `tdf169952_multiple_OLEs.odp`, ...). None of the 196 flat files there holds one.
That corpus is biased toward edge cases; it is a sample, not a rate.

| Check | Command | Result |
| --- | --- | --- |
| Focused tests | `pytest tests/test_odf_ole_object.py tests/test_ooxml_ole_part.py` | 15 passed |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (121 rules)`; the new pair is a manifest package against a `mimetype`-only zip |
| Library, CLI, encodings | `docs/research/probe_rule_coverage.py --verify` | passed, no failures |
| Benign corpus | `docs/verification/measure_precision.py --fail-over` | unchanged: default 1/328, both agent policies 4/328, all in `windows/` |
| Known gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0 |
| Worst case | `docs/verification/check_worst_case_timing.py` | `PASS: 109 adversarial inputs, each exactly 4 MiB` |
| Rule lint | `docs/verification/lint_rules.py` | `local rules compiled and linted (89)` |
| Match cap | `docs/research/probe_match_cap.py` | `3635 flooded texts over 84 rules ... 0 with a cap blind spot, 0 fail` |
| Conformance | `uv run yara-gate conform` | `CONFORM PASS: 141 fixtures, 423 checks, 0 changed verdicts, 0 changed findings` |
| Cost | 4 MiB of `object-ole` elements holding PNG base64, `agent-ingest` | 1.44 s branch, 1.28 s base, with other scans running |

**Differential.** 6,157 files scanned under all three policies with the base and the branch source, comparing verdict, incomplete reason, and each finding's rule id, severity, view, member path, offset, and length: the 3,456 files of the [inline-content record](2026-12-01-word-inline-content.md), LibreOffice's 1,549 Word test files, and the 1,208 OpenDocument files above (16 listed files had been removed since the list was made). **12 scans changed, the 12 packages the count above found**, each by an added `heuristic_odf_oleobject` and nothing else: 11 from clean to advisory / block / block, and `tdf169979.odp`, already held, with the finding added. No finding was removed, and the 87 incomplete scans are the same in both. No Word, PowerPoint, Excel, or installed file changed.

## Demo and Pages

One pair was added to `showcase.py`: `odt_ole_object_part`, an OpenDocument report whose
frame holds a `draw:object-ole` reaching a compound file stored as `Pictures/chart.dat` (the
inert `Ole10Native` note the Word pair uses), and `odt_picture_part`, the same frame with a
one-pixel PNG. LibreOffice 24.2 imported one object from the first and one picture from the
second.

| Case | base | branch |
| --- | --- | --- |
| `odt_ole_object_part` | clean / clean / clean | advisory / block / block |
| `odt_picture_part` | clean / clean / clean | clean / clean / clean |

The conformance manifest was regenerated (`b1ce29e735df9577`, 141 fixtures, insertions only).
`web-demo/recordings.json` was re-recorded from real scans (140 scenarios × 3 policies);
compared with `main`'s recordings, the 138 earlier scenarios are identical and two were added.
In Chromium, the built Pages replay showed the six expected outcomes, with the finding
described as a structural check in archive member 3 and no console error, and the live
`yara-gate demo` on loopback, with a disposable rules copy, returned the same verdicts, exit
codes, and rule id.

## Review finding (Codex, on `e5d923c`)

**P2: the flat check matched raw bytes.** Reproduced on `e5d923c`: a flat file whose object
had a comment or a processing instruction between `draw:object-ole` and
`office:binary-data`, a CDATA wrapper around the base64, a comment inside its first
characters, or a UTF-16 encoding scanned clean under every policy. The plainly written form
was held. LibreOffice 24.2 imported the object from each of those spellings of `ole2.fodt`
(converted to `.docx`, one `word/embeddings/` member each).

**Fix.** The flat check now runs on the unit as an XML parser reads it: `content.odf_flat_object`
transcodes UTF-16 (`utf8_xml`) and resolves comments, processing instructions, CDATA, and
the part's own entities (`plain_xml`), as the Office readers do, and the pattern steps over
the mark a removal leaves. The package-member test is unchanged and stays in `heuristics`.

**After.** All five spellings are advisory / block / block, and the image and prose near
misses stay clean. The 1,208 OpenDocument files: 0 scans changed against `e5d923c`.
`check_rule_pairs.py` (121 rules), `probe_rule_coverage.py --verify`,
`check_worst_case_timing.py` (PASS, 109 inputs), and `yara-gate conform` (141 fixtures) pass.
`tests/test_odf_ole_object.py` covers the five spellings (20 passed with the OOXML tests).

## Limits

- Flat OPC is not read: LibreOffice does not open it as a document here, and Word was not run.
- The object's contents are not read: an equation and a packaged script get the same advisory.
- An `.oxt` extension also lists `META-INF/manifest.xml`; a compound file inside one is
  reported. None was seen.
- A compound file written as base64 is found only inside `object-ole`; one written elsewhere
  in a flat file (as `office:binary-data` of an image) is not an object LibreOffice runs, and is
  not reported.
