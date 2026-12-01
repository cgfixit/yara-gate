# `heuristic_ooxml_dde`: DDE as a word, and parts the field reader did not read (2026-12-01)

Source: `main` at `b284219`, branch `claude/confident-noether-1wmznk`. Linux x86_64 (a cloud
container, 4 cores), Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs,
LibreOffice 24.2.7.2 as the reader. One condition in `ooxml_structure_findings` changes and the
scan record gains one optional count. The finding's id and severity are unchanged, and no rule
changes. The leads are findings 3 and 4 of
[#376](https://github.com/cgfixit/yara-gate/issues/376): a DDE field beside an oversized tag
that neither the field reader nor the byte test reported, and specificity through structure.

## On the base revision

**Verified** with `scan_bytes` on `b284219` and with LibreOffice
(`soffice --headless --convert-to fodt`, a scratch profile, no network). Every DDE operand is
the word `inert`; no fixture names a program that runs. The verdict was the same under all three
policies unless two are shown.

| Fixture (`.docx`, deflated) | LibreOffice reads | `b284219` | Now |
| --- | --- | --- | --- |
| `w:fldSimple` with `DDEAUTO "inert" "inert"` (control) | `DDEAUTO "inert" "inert"` | block | block |
| The same field beside one tag of 70,000 bytes | the same field | no DDE finding | block, `long_tag: 1` |
| The same field beside one tag of 2,000,000 bytes | the same field | no DDE finding | block, `long_tag: 1` |
| The same field in a part with `<!DOCTYPE w:document>` | the same field | clean | block, `doctype: 1` |
| A complex `DDEAUTO` field beside the 70,000-byte tag | the same field | block | block, `long_tag: 1` |
| `ddeauto` in small letters beside the 70,000-byte tag | `ddeauto "inert" "inert"` | no DDE finding | no DDE finding, `long_tag: 1` |
| A page-number field, revision id `00A1B2C3` (control) | a page number | clean | clean |
| A page-number field, revision id `00DDE4A1` | a page number | block | clean |
| A page-number field and a cell shaded `B6DDE8` | a page number | block | clean |
| A page-number field and the line `ADDED IN REVISION 2` | a page number | block | clean |
| A page-number field and `ADDENDUM A: EMBEDDED SYSTEMS, BIDDER LIST` | a page number | block | clean |
| A page-number field and the sentence "Excel can exchange data over DDE links." | a page number | block | block |
| A quoted type, `"DDEAUTO" inert inert`, and a cell shaded `B6DDE8` | `"DDEAUTO" inert inert` | block | block |
| A simple page-number field beside the 70,000-byte tag | a page number | no DDE finding | no DDE finding, `long_tag: 1` |
| A simple page-number field, the 70,000-byte tag, and the DDE sentence | a page number | no DDE finding | block, `long_tag: 1` |

The oversized tag in these fixtures is a VML shape with a base64 attribute, which the bundled
`agent_base64_blob` rule reports as an advisory on both revisions; "no DDE finding" rows carry
that advisory and nothing else. The demo pair below uses a tag of plain coordinates and has no
other finding.

Two things are wrong on `b284219`.

1. **A miss.** `dde_field` leaves a part with a DOCTYPE, a tag over 64 KiB, or a part past its
   other bounds to the byte test, and the byte test looks for `instrText` or `fldChar`. A
   `w:fldSimple` has neither, so a simple DDE field in such a part was reported by nothing, and
   the scan record did not say the reader had stopped. The
   [November 28 record](2026-11-28-dde-field-instructions.md#codex-security-review) states the
   reader's side of this boundary; the simple field with capitals is the part of it a byte
   test can still see.
2. **A false block.** The byte test looked for the letters `DDE` anywhere in the unit. They
   stand inside a table shading colour (`B6DDE8`), a revision id, `ADDED`, `ADDENDUM`,
   `EMBEDDED`, `BIDDER`, and base64. Any such part that also holds a complex field (a page
   number, a table of contents, a hyperlink) was blocked under every policy.

## The change

`ooxml_structure_findings` now reads the answer of `dde_field` three ways:

- **True**, a DDE or DDEAUTO field was read: block, as before.
- **False**, the unit was read and holds no such field, or it is no XML part (a container, a
  binary file): the byte test still runs, and `DDE` counts only as a word, with no letter,
  digit, or underscore on either side, optionally followed by `AUTO` in any case. This is the
  word test the reader already applies to a nested field.
- **None**, the part was not read: the byte test of `b284219` runs unchanged, letters
  anywhere, and also counts a `fldSimple`. Nothing read this part's fields, so it stays as
  wide as it was and gains the one field shape it could not see.

Each None is counted by reason in `office_field_skips` on the scan record: `doctype`,
`not_well_formed`, `part_size` (over 16 MiB), `long_tag` (a tag over 64 KiB), or `field_limit`
(past 64 nested fields or 1 MiB of instruction text). The compact JSON report and the SARIF
run properties carry the key only when a count exists, as `web_json_skips` does, and the live
demo shows a coverage warning. The count changes no verdict and no policy decision.

A first version applied the word test to unread parts as well. The generated check below
broke it: a small-letter DDE field in an unread part, which `b284219` held only because other
bytes in the part spelled `DDE`, went clean. That version was dropped.

## Evidence

**Generated parts with a known answer.** 60,000 parts from three seeds, each with one to three
simple or complex fields (types `DDE`, `DDEAUTO`, `DDEAuto`, `DDEauto`, the same in small and
mixed letters, `PAGE`, `REF`, `HYPERLINK`, `TOC`, `DDEX`, `XDDE`, `MERGEFIELD BIDDER`),
optional shading, revision ids, capital headings, the DDE sentence, and, in half, a 68,000-byte
tag or a DOCTYPE. Each was read by the check of `b284219` and by the changed one.

| Seed | DDE field | Held on `b284219` | Held now | Clean before, held now | Held before, clean now | DDE field still clean |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 9,686 | 14,510 | 14,476 | 2,701 | 2,735 | 203 |
| 2 | 9,891 | 14,712 | 14,655 | 2,653 | 2,710 | 190 |
| 3 | 9,859 | 14,679 | 14,621 | 2,735 | 2,793 | 202 |

- No part with a DDE field that `b284219` held is clean now (0 of 60,000).
- Every part that went clean was read by the field reader, holds no DDE field and no word
  DDE, and holds the letters inside a longer token.
- Every part newly held was unread and holds a simple field. Of seed 1's 2,701: 1,137 hold a
  DDE field `b284219` missed, 163 hold the DDE sentence, and 1,401 hold only letters inside a
  longer token. The last two are the cost of counting a simple field in an unread part.
- The 595 DDE fields still clean are in small or mixed letters in an unread part with no
  capital `DDE` anywhere. Each carries a count in `office_field_skips`.

The generator makes half its parts unread and puts the letters in most of them; these are
counts over that mix, not rates for real documents.

**Real documents.** Apache POI 5.2.5's `test-data` and the python-docx 1.2.0 source archive
(both public; the POI archive's SHA-512 matched its published checksum): 2,085 files, of them
220 Word packages, 364 workbooks, 89 presentations, and 168 `.doc` files, scanned under all
three policies on both revisions.

| | Files | Scans | Changed scans | Units counted in `office_field_skips` |
| --- | --- | --- | --- | --- |
| POI and python-docx test documents, three policies | 2,085 | 6,255 | 0 | 0 |
| Installed files (LibreOffice, `/usr/share/doc`, `/usr/share/xml`, Python and Perl libraries, man pages) and this repository's tests, docs, rules, and web demo at `b284219`, default policy | 8,606 | 8,606 | 0 | 0 |

Of 206 readable Word packages (14 more are test files that are not readable zips), 35 hold a field, and seven hold the letters `DDE` in an XML
part: six only inside longer tokens (`B6DDE8` twelve times, a hex id four times) and one as a
word. None of the six holds the letters and a complex field in the same part, so no real file
here changes. Of 168,124 revision and paragraph ids in those packages, two hold `DDE`.

**A Flat OPC file with a picture.** A single-file Word XML document with one page-number field
and one base64 picture part, 200 files per size, read by both checks at the function level.
LibreOffice did not import these fixtures (they carry no relationship parts), so this row has
no reader behind it.

| Picture bytes | Letters `DDE` present | Held on `b284219` | Held now |
| --- | --- | --- | --- |
| 16,384 | 17 | 17 | 0 |
| 65,536 | 61 | 61 | 1 |
| 262,144 | 153 | 153 | 1 |
| 1,048,576 | 199 | 199 | 2 |

**Time.** One 4 MiB part with a page-number field, best of three, `ooxml_structure_findings`
alone: ordinary prose 0.019 s before and 0.020 s now; `XDDEX` repeated 0.025 s and 0.043 s;
`B6DDE8` repeated 0.018 s and 0.030 s. The pattern leads with its letters so the search skips
to them; 200,000 random strings gave the same matches as the plain spelling of the pattern.

## Demo pair

| Fixture | LibreOffice reads | `b284219` | Now |
| --- | --- | --- | --- |
| `word_dde_long_tag_field`: a simple DDEAUTO field beside a freehand line of 9,000 points in one tag (75,117 bytes) | `DDEAUTO c:\\windows\\system32\\cmd.exe "/k echo inert"` | clean | block under every policy, `long_tag: 1` |
| `word_page_shaded_table`: the same report with a page-number field and a cell shaded `B6DDE8` | a page number, and the shading | block | clean under every policy |

The catalog is 64 pairs and 131 scenarios, and the conformance kit 132 fixtures. The Pages
recorder refuses a control whose record carries `office_field_skips`, so the page cannot show
a clean twin with an unread part behind it.

## Checks

- `docs/verification/check_rule_pairs.py`: passed (120 rules), with three new pairs for this
  check.
- `docs/verification/lint_rules.py`: 89 rules compiled and linted.
- `docs/research/probe_rule_coverage.py --verify`: passed.
- `yara-gate conform`: `CONFORM PASS: 132 fixtures, 396 checks, 0 changed verdicts, 0 changed
  findings`.
- `ruff check`, `ruff format --check`, `mypy --strict src scripts`: clean.
- `tests/test_office_field_skips.py`: 17 tests. On `b284219` they cannot run: `dde_field`
  takes no count and the samples do not exist.

## What this gives up

- An unread part with a simple field and the letters `DDE` anywhere is now blocked. Such a
  part with a complex field was blocked before. No part in 10,691 real files was unread.
- A base64 run can still hold `DDE` between two characters outside the word class (`+`, `/`,
  a line end). That is the one or two files per 200 in the Flat OPC table.

## What this does not show

- Word did not run. LibreOffice is the reader, as in the November 28 record.
- A DDE field in small letters, written with a character reference, or split across runs is
  still not reported in an unread part. The record now counts the part. Holding on that count
  is a policy decision left to the maintainer.
- The byte test still blocks a read part that names DDE as a word beside any field. One real
  file does: POI's `bug59058.docx`, a paper on the pesticide residues DDT and DDE with citation
  fields, is blocked on both revisions. Clearing it means dropping the byte test where the
  reader read the part, which the November 28 record kept as cover for shapes Word may read
  and LibreOffice does not.
- `_FIELD_LONG_TAG` finds a long tag as a run with no `<` or `>` in it. A `>` inside an
  attribute value ends that run, so a tag of many short attributes that each hold one is
  parsed. The 16 MiB part bound still applies. Not measured here.
- Spreadsheet DDE, RTF, `.doc`, and Word HTML are not read by this check, as before.
- 10,691 files on one machine and 60,000 generated parts are not a false-positive rate.
