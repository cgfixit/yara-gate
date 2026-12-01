# `heuristic_ooxml_dde`: DDE as a word, and Word parts the field reader cannot read (2026-12-01)

Source: `main` at `b284219`, branch `claude/confident-noether-1wmznk`. Linux x86_64 (a cloud
container, 4 cores), Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs,
LibreOffice 24.2.7.2 as the reader. One condition in `ooxml_structure_findings` changes, and
the scan gains one incomplete reason, `word field part unread`. The finding's id and severity
are unchanged, and no rule changes. The leads are findings 3 and 4 of
[#376](https://github.com/cgfixit/yara-gate/issues/376). The incomplete outcome is the
maintainer's decision of December 1 on the three options put to them there.

## On the base revision

**Verified** with `scan_bytes` on `b284219` and with LibreOffice
(`soffice --headless --convert-to fodt`, a scratch profile, no network). Every DDE operand is
the word `inert`; no fixture names a program that runs. Each fixture is a full `.docx` whose
document part holds one simple field, `ddeauto "inert" "inert"`, in small letters. The result
was the same under all three policies.

| The document part | LibreOffice reads | `b284219` | Now |
| --- | --- | --- | --- |
| Holds one tag of 68,000 bytes | `ddeauto "inert" "inert"` | clean | incomplete |
| Opens with `<!DOCTYPE w:document>` | the same field | clean | incomplete |
| Declares the namespace as `http&#58;//…`, beside the long tag | the same field | clean | incomplete |
| Takes the namespace from a DOCTYPE attribute default | the same field | clean | incomplete |
| Uses the Strict namespace, beside the long tag | the same field | clean | incomplete |
| Is UTF-16, beside the long tag | the same field | clean | incomplete |
| Declares the namespace through a DOCTYPE entity | not converted | clean | incomplete |

And the false block, with a complex page-number field in each:

| The document part | LibreOffice reads | `b284219` | Now |
| --- | --- | --- | --- |
| Revision id `00A1B2C3` (control) | a page number | clean | clean |
| Revision id `00DDE4A1` | a page number | block | clean |
| A cell shaded `B6DDE8` | a page number | block | clean |
| The line `ADDED IN REVISION 2` | a page number | block | clean |
| `ADDENDUM A: EMBEDDED SYSTEMS, BIDDER LIST` | a page number | block | clean |
| The sentence "Excel can exchange data over DDE links." | a page number | block | block |
| A quoted type, `"DDEAUTO" inert inert`, and a cell shaded `B6DDE8` | `"DDEAUTO" inert inert` | block | block |

Two things are wrong on `b284219`.

1. **A miss.** `dde_field` leaves a part with a DOCTYPE, a tag over 64 KiB, or a part past its
   other bounds to the byte test. The byte test looks for `DDE` in capitals beside `instrText`
   or `fldChar`, so a simple field, or any field in small letters, was reported by nothing, and
   the record did not say the reader had stopped. The
   [November 28 record](2026-11-28-dde-field-instructions.md#codex-security-review) states this
   boundary.
2. **A false block.** The byte test looked for the letters `DDE` anywhere in the unit. They
   stand inside a table shading colour (`B6DDE8`), a revision id, `ADDED`, `ADDENDUM`,
   `EMBEDDED`, `BIDDER`, and base64. Any such part that also holds a complex field was blocked
   under every policy.

## The change

`ooxml_structure_findings` returns its findings and an incomplete reason, as the Keras, MCP,
and Office checks beside it do. It reads the answer of `dde_field` three ways:

- **True**, a DDE or DDEAUTO field was read: block, as before.
- **False**, the unit was read and holds no such field, or it is no XML part: the byte test
  still runs, and `DDE` counts only as a word, with no letter, digit, or underscore on either
  side, optionally followed by `AUTO` in any case.
- **None**, the unit was not read: the byte test of `b284219` runs unchanged. When the unit
  also declares a WordprocessingML namespace, the scan is incomplete with
  `word field part unread`, under every policy, with its findings kept.

A unit declares the namespace when a namespace declaration names the transitional or the
Strict address in quotes, when a declaration's value holds a reference (`&`), or when the unit
holds `<!ENTITY` or `<!ATTLIST`, which can supply one. Without a declaration no element in the
unit is a Word field, whatever the unit mentions.

`dde_field` itself is as on `b284219`, apart from one helper that both it and the new test
use to read a UTF-16 part.

## Which unread unit is held

Three rules were built and run on one matrix of 20 units before one was chosen.

| Rule | Word parts left complete | Units that are no Word part, held |
| --- | --- | --- |
| Any unit the reader left unread | 0 | 4: two HTML pages, a README, a javadoc page |
| A unit the Office part chooser (`_office_part`) gives the `word` role | 2: a Flat OPC package, a glossary part | 0 |
| A unit that declares a WordprocessingML namespace (chosen) | 0 | 1: an HTML page that quotes a whole Word root tag in plain quotes |

Three Microsoft Learn pages were fetched on December 1 to test the first rule on real text.
`dde_field` returns None for the `SimpleField` and `FieldCode` class pages, which name
`fldSimple` and `instrText`; neither declares the namespace, so both scan as on `b284219`.
The third page declares the address and names no field element. Under the first rule two of
the three would be incomplete. All three are blocked on both revisions by `doc_svg_active`,
which is another matter and is not changed here.

## What was tried and dropped

- **The word test in unread parts.** A generated check broke it: a small-letter DDE field in an
  unread part, which `b284219` held only because other bytes in the part spelled `DDE`, lost
  its finding.
- **A count instead of a hold.** The first published version counted unread parts in an
  optional `office_field_skips` report key and left the verdict alone. The incomplete reason
  replaces it: one fact, in the place every consumer already reads.
- **Counting a `fldSimple` in the byte test for unread parts.** It closed the simple-field miss
  in capitals only, and could block an HTML page that names the element. With the scan
  incomplete it adds nothing.

## Evidence

**Generated parts with a known answer.** 60,000 parts from three seeds, each with one to three
simple or complex fields (types `DDE`, `DDEAUTO`, `DDEAuto`, `DDEauto`, the same in small and
mixed letters, `PAGE`, `REF`, `HYPERLINK`, `TOC`, `DDEX`, `XDDE`, `MERGEFIELD BIDDER`),
optional shading, revision ids, capital headings, the DDE sentence, and, in half, a 68,000-byte
tag or a DOCTYPE.

| Seed | Parts with a DDE field | Of those, clean on `b284219` | Of those, complete and clean now | Unread parts | Incomplete now | Finding on `b284219`, none now |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 9,686 | 1,340 | 0 | 9,999 | 9,999 | 2,735 |
| 2 | 9,891 | 1,354 | 0 | 10,021 | 10,021 | 2,710 |
| 3 | 9,859 | 1,372 | 0 | 10,057 | 10,057 | 2,793 |

- No part with a DDE field is complete and clean now. On `b284219` 4,066 were.
- A scan is incomplete exactly when the part was unread. No read part is incomplete.
- Every part that lost a finding was read by the field reader, holds no DDE field and no
  word DDE, and holds the letters inside a longer token. No part gained a finding.
- About 5,100 unread parts per seed hold no DDE field and are incomplete now. That is the
  cost of the decision; the generator makes half its parts unread, so it is no rate.

**Real documents.** Apache POI 5.2.5's `test-data` and the python-docx 1.2.0 source archive
(both public; the POI archive's SHA-512 matched its published checksum): 2,085 files, of them
220 Word packages, 364 workbooks, 89 presentations, and 168 `.doc` files.

| | Files | Scans | Changed scans |
| --- | --- | --- | --- |
| POI and python-docx test documents, three policies | 2,085 | 6,255 | 0 |
| Installed files (LibreOffice, `/usr/share/doc`, `/usr/share/xml`, Python and Perl libraries, man pages) and this repository's tests, docs, rules, and web demo at `b284219`, default policy | 8,606 | 8,606 | 0 |

No real file became incomplete, and none changed in any other way. Of 206 readable Word
packages (14 more are test files that are not readable zips), 35 hold a field, and seven hold
the letters `DDE` in an XML part: six only inside longer tokens (`B6DDE8` twelve times, a hex
id four times) and one as a word. `measure_precision.py` over the 328-file benign corpus
reports no incomplete scan and the held counts it had: 1 under default, 4 under each agent
policy.

**A Flat OPC file with a picture.** A single-file Word XML document with one page-number field
and one base64 picture part, 200 files per size, read by both checks at the function level.
LibreOffice did not import these fixtures (they carry no relationship parts), so this table
has no reader behind it. None is incomplete.

| Picture bytes | Letters `DDE` present | Held on `b284219` | Held now |
| --- | --- | --- | --- |
| 16,384 | 17 | 17 | 0 |
| 65,536 | 61 | 61 | 1 |
| 262,144 | 153 | 153 | 1 |
| 1,048,576 | 199 | 199 | 2 |

**A file through a gate home.** `word_unread_field_part` in a disposable `--home`, once under
each policy, with the CLI:

| Step | Exit | Where the copy is |
| --- | --- | --- |
| `b284219` scans the inbox copy | 0 | `clean/` |
| The change: `yara-gate rescan` | 2, `newly_incomplete: 1` | `quarantine/` |
| The change: the same bytes dropped again and scanned | 2, `reason=word field part unread` | `quarantine/` |
| `yara-gate held` | | disposition `incomplete` |
| `yara-gate release` with a reason | 2, `no blocked copy with that digest` | `quarantine/` |

**A model of those steps.** A TLA+ model of one Word file (a page number only, a DDE field, or
fields unread) moved by four actions (you drop the file, the gate scans it, you upgrade the
gate, you run rescan) was checked with TLC 1.8.0: 29 states. Three rules hold: the new gate
never admits a file whose fields nothing read; a file with a DDE field is never admitted by
either gate; a plain file is never held. One rule breaks, by a path of three steps: drop the
file, the old gate admits it, upgrade the gate. The copy stays in `clean/` until `rescan` runs.
The table above is that path replayed on the real commands. An upgrade alone withdraws nothing.

**Time.** One 4 MiB part with a page-number field, best of three, `ooxml_structure_findings`
alone: ordinary prose 0.021 s before and 0.022 s now; `XDDEX` repeated 0.019 s and 0.038 s;
`B6DDE8` repeated 0.019 s and 0.031 s. An unread 4 MiB unit made of `xmlns` declarations, of
declarations that never close, or of `xmlns=` alone: 0.002 s before and at most 0.062 s now,
the cost of the namespace test. The Codex review of `2d3760e` found that test quadratic: a
unit of `xmlns:` repeated 8,000 times (48 KiB) took 5.1 s, **verified** here, because a prefix
could swallow the next `xmlns:`. A prefix now holds no colon and the pattern gives nothing
back: the same unit takes 0.001 s and 4 MiB of it 0.085 s, and 300,000 random strings match
as they did. 200,000 random strings gave the same matches for the word
pattern as its plain spelling.

## Demo catalog

| Fixture | LibreOffice reads | `b284219` | Now |
| --- | --- | --- | --- |
| `word_dde_shaded_table`: a report with a shaded table whose one field is DDEAUTO | `DDEAUTO c:\\windows\\system32\\cmd.exe "/k echo inert"` | block | block |
| `word_page_shaded_table`: the same report with a page-number field | a page number, and the shading | block | clean |
| `word_unread_field_part`: a page-number field beside one tag of 9,000 points (75,117 bytes) | a page number | clean | incomplete under every policy |

The catalog is 64 pairs and four scans that cannot finish, 132 scenarios, and the conformance
kit 133 fixtures.

## Checks

- `docs/verification/check_rule_pairs.py`: passed (120 rules), with one new pair. One pair
  from `b284219` was rewritten: its hit opened with white space before an XML declaration,
  which is not well-formed and is now an incomplete scan. It keeps the white space and drops
  the declaration.
- `docs/verification/lint_rules.py`: 89 rules compiled and linted.
- `docs/research/probe_rule_coverage.py --verify`: passed.
- `yara-gate conform`: `CONFORM PASS: 133 fixtures, 399 checks, 0 changed verdicts, 0 changed
  findings`. No fixture from `b284219` moved.
- `ruff check`, `ruff format --check`, `mypy --strict src scripts`: clean.
- `tests/test_office_field_unread.py`: 27 tests.

## What this gives up

- A legitimate Word file is held as incomplete when a part with any field has a tag over
  64 KiB, a DOCTYPE, is over 16 MiB, or is not well-formed. It cannot be released: `release`
  takes a blocked copy, and this one stays in `quarantine/`. No part in 10,691 real files was
  unread, which is a sample and not a rate.
- A unit that was a block on `b284219` through the byte test in an unread Word part is now
  incomplete, exit 2 where it was exit 1. It is still held, and the finding is kept.
- A non-Word unit is incomplete when it opens with a tag, names `fldSimple` or `instrText`,
  does not parse as XML, and quotes a WordprocessingML namespace declaration in plain quotes:
  an HTML page that shows a whole Word root tag.
- A copy admitted before the upgrade stays in `clean/` until `yara-gate rescan` runs.

## What this does not show

- Word did not run. LibreOffice is the reader, as in the November 28 record.
- The byte test still blocks a read part that names DDE as a word beside any field. One real
  file does: POI's `bug59058.docx`, a paper on the pesticide residues DDT and DDE with citation
  fields, is blocked on both revisions.
- `_FIELD_LONG_TAG` finds a long tag as a run with no `<` or `>` in it. A `>` inside an
  attribute value ends that run, so a tag of many short attributes that each hold one is
  parsed. The 16 MiB part bound still applies. Not measured here.
- A UTF-32 part, and a part in an encoding expat does not read, are not covered.
- Spreadsheet DDE, RTF, `.doc`, and Word HTML are not read by this check, as before.
- 10,691 files on one machine and 60,000 generated parts are not a false-positive rate.
