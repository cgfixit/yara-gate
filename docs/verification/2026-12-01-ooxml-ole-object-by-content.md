# `heuristic_ooxml_oleobject`: an embedded object under another name (2026-12-01)

Source: `main` at `5646a36`, branch `claude/confident-noether-1wmznk`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. LibreOffice 24.2.7.2,
headless, is the reader. The finding's id and severity are unchanged, and no rule changes.
The lead is the part of finding 4 of
[#376](https://github.com/cgfixit/yara-gate/issues/376) that the
[November 28 record](2026-11-28-ooxml-oleobject-name.md) left open: confirm an embedded
object by what the package holds, not by what a part is called.

## On the base revision

**Verified** with `scan_bytes` on `5646a36`. The check read a member's name: a compound file
was reported when its path held `oleobject`.

| Input | default | agent-ingest | agent-document |
| --- | --- | --- | --- |
| Apache POI's `drawing.docx`: an OLE `Package` object at `word/embeddings/oleObject1.bin` | advisory | block | block |
| The same file with that part renamed `word/media/image9.dat` and its relationship repointed | clean | clean | clean |
| POI's `EmbeddedDocument.docx` as published: an Excel 97-2003 worksheet embedded as `word/embeddings/Microsoft_Office_Excel_97-2003_Worksheet1.xls` | clean | clean | clean |

The third row is a file Word wrote. Word names an embedded legacy workbook or document after
its type, not `oleObject`, and the relationship that reaches it has the same `oleObject` type.

**Verified with the reader.** Each file was converted with
`soffice --headless --convert-to odt`, and the result was read for `draw:object-ole` and a
compound file behind it.

| Variant of the renamed file | LibreOffice imports the object |
| --- | --- |
| As renamed | yes |
| Relationship `Type` changed to `…/image`, to `…/package`, to `urn:example:nothing`, to capitals, to the Strict address, or written with a character reference | yes, each |
| Relationship part in UTF-16, with single quotes, or with a DOCTYPE | yes, each |
| `o:OLEObject` with `Type="Link"`, with no `Type`, with no `ProgID`, or under another prefix | yes, each |
| `o:OLEObject` with no `r:id`, or removed | no |
| The relationship removed, or marked `TargetMode="External"` | no |
| `[Content_Types].xml` renamed `[content_types].xml`, `/[Content_Types].xml`, `x/[Content_Types].xml`, or removed | not opened as a document |

So the reader follows the relationship id the document's object element names to whatever
part it points at. The part's name, its folder, and the relationship's stated type decide
nothing. It opens a package only when the zip lists `[Content_Types].xml` under that exact
name.

## The change

A zip member now knows whether its own archive lists `[Content_Types].xml`
(`ContentUnit.package`, set in `content._zip_members`; the comparison ignores case). Inside
such a package `ooxml_structure_findings` reports a member that is a compound file, whatever
it is called and wherever it lies. `vbaProject.bin` is a compound file with its own finding
and gets no second one. Outside a package the name test of November 28 stands.

The flag is read from the directory the archive reader already walks, so nothing is parsed a
second time, and each archive answers for its own members: a package inside a plain zip is
still a package, and a `.doc` beside other attachments in a plain zip is not an embedded
object.

A relationship reader was the first design and was dropped: the table above shows the
reader ignores the relationship's type, so a test on that type is passed by writing `image`.

## Evidence

**Direct runs**, `scan_bytes`, three policies, the change against `5646a36`:

| Input | `5646a36` | The change |
| --- | --- | --- |
| `drawing.docx` as published | advisory, block, block | the same |
| The renamed part, and the renamed part behind an `image` relationship | clean | advisory, block, block |
| `EmbeddedDocument.docx` as published | clean | advisory, block, block |
| The catalog's `word_ole_object_part` (LibreOffice imports one object from it) | clean | advisory, block, block |
| Its twin `word_picture_part` (LibreOffice imports one picture) | clean | clean |
| The renamed file with `[Content_Types].xml` removed | clean | clean |
| The same compound file beside a text file in a plain zip | clean | clean |

**Real documents.** The 2,085 files of Apache POI 5.2.5's `test-data` and python-docx 1.2.0
used on [December 1](2026-12-01-office-dde-word-and-unread-parts.md), under three policies.

| Compared | Scans | Changed scans | Changed files |
| --- | --- | --- | --- |
| `5646a36` and the branch before this change (`9839c63`) | 6,255 | 0 | 0 |
| `9839c63` and this change | 6,255 | 24 | 8 |

All 24 changes add `heuristic_ooxml_oleobject` on a compound-file member; none removes a
finding and none is incomplete. Six of the eight files were held already and gain a finding
on one more member. Two are newly reported, advisory under `default` and held under both
agent policies: `EmbeddedDocument.docx` and
`aascu.org_workarea_downloadasset.aspx_id=5864.pptx`. Each embeds an Excel 97-2003
worksheet.

A census of those files, by directory and first bytes: 667 are packages and 39 of them hold
a compound-file member. Those members are 32 named `oleObject…`, 18 `vbaProject.bin`, and 14
others (`.xls`, `.doc`, one `.cbn`), every one of the 14 the target of an `oleObject`
relationship. No compound-file member in the set is anything else.

**Installed files.** Every file on this machine that opens with a zip header (628, of
which two are packages and none holds a compound file), LibreOffice's `share` tree,
`/usr/share/doc`, and this repository's tests, docs, rules, and web demo at `9839c63`:
4,968 files under the default policy, `9839c63` against this change, 0 changed scans. That
run is the regression check on the archive reader, which the change touches.

**Not changed, by a run on the change.** The same object in an OpenDocument file
(LibreOffice's own conversion of `drawing.docx`, where it is the member `Obj100`) is clean
under every policy, as it was before: an OpenDocument package lists no
`[Content_Types].xml`.

**Browser**, Chromium through Playwright, no console errors in either run:

- The live demo, `yara-gate demo --port 8770 --rules <disposable copy of rules/local>`, at
  `2f1cdc1`: `word_ole_object_part` scanned as one `heuristic_ooxml_oleobject` finding,
  "Review before agent access" under `default` and "Hold before agent access" under both
  agent policies; `word_picture_part` as "No findings detected" under all three.
- The Pages replay built by `scripts/build_pages.py` from recordings made at `2f1cdc1`:
  65 of 65 attacks held under `agent-ingest`, 65 of 65 twins clean, 0 findings in 195 twin
  recordings; the new pair shows advisory and exit 0 under `default`, block and exit 1 under
  both agent policies, and its twin clean. The replay scans nothing.

## What this does not show

- Word was not run. That Word follows the relationship id whatever the part is called is the
  packaging standard's rule and LibreOffice's behaviour here; Word's own tolerance for a
  wrong relationship type, or for a content-types entry in another case, is not measured.
- Two real files of 2,085 are newly held by the agent policies. That is a count on a
  developer test corpus, not a rate for any mailbox.
- A package that is not an Office document also lists `[Content_Types].xml` (a NuGet or
  VSIX package, an XPS file). A compound file inside one, such as an `.msi`, is now reported
  under this id. None was on this machine or in the corpus (one `.xps`, no compound file).
- A single-file (Flat OPC) Word document carries its parts as base64 inside XML and is not
  read by this check. An OpenDocument package is not either. Both are on the
  [backlog](../research/detection-backlog.md).
- What the compound file holds is not read: an equation and a packaged script get the same
  advisory.

## Commands

```sh
uv run python docs/verification/check_rule_pairs.py
uv run python docs/research/probe_rule_coverage.py --verify
uv run python scripts/build_conformance.py && uv run yara-gate conform
uv run python scripts/record_pages_demo.py --output web-demo/recordings.json
uv run pytest tests/test_ooxml_ole_part.py tests/test_demo.py -q
```

`check_rule_pairs.py` printed `rule pairs passed (120 rules)`; `conform` printed
`CONFORM PASS: 135 fixtures, 405 checks, 0 changed verdicts, 0 changed findings`.
