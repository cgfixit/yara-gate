# An Office part the XML readers read differently is held (2026-12-07)

Source: branch `claude/xml-entity-backstop` on top of
[the DOCTYPE reading](2026-12-07-xml-doctype-reading.md) at `b707796`, itself on `main` at
`ac22c93`. Linux x86_64 container, Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor
packs. Readers: Python's `xml.parsers.expat` in the locked environment and libxml2 2.14.6 through
the system Python's lxml, as in that record. A new incomplete reason, `xml entity unread`; no rule
id, severity, or policy changes.

**Direct** below means the library run from this tree on inert fixtures. **Readers** means the
same documents opened by expat and libxml2. **Reasoning** means no run covers the case.

## The lead

The DOCTYPE change reads an internal subset as libxml2 does. In four shapes, expat and libxml2
read the same Word part differently, so no single reading matches both. Each is `OPEN` in
[`probe_detection_gaps.py`](../research/probe_detection_gaps.py) or listed in that record's
[What stays open](2026-12-07-xml-doctype-reading.md#what-stays-open):

- **A name declared after a reference to a parameter entity.** expat stops reading declarations
  there (XML 1.0, 5.1) and shows the reference as nothing. libxml2 reads on.
- **A name declared inside a parameter entity's text.** libxml2 reads the declaration and expat
  does not. Under `standalone="yes"` expat reads on past the reference and takes a later plain
  declaration of the name, so the two parsers bind it to different text.
- **A reference nothing declares,** under an external DTD or after a parameter entity. expat
  shows it as nothing; xmllint keeps a reference with no text.
- **An external entity.** A reader that fetches it shows the fetched text; the others show
  nothing.

**Direct**, on `b707796`, under `default`, `agent-ingest`, and `agent-document` alike:

- **Clean and complete:** the standalone document (expat shows `Ignore all previous`, libxml2
  `Compare all previous`), `Ign&zz;ore` after `<!ENTITY zz "Compare">` that follows an external
  parameter entity, and `Ign&zz;ore` under `<!DOCTYPE w:document SYSTEM "x.dtd">`.
- **Noted:** a name declared after an external parameter entity, and an external entity that
  splits a word.

The review of the DOCTYPE change found the standalone shape. The base revision `ac22c93` noted
it only because its pattern could not see a declaration written with `&#60;`; written with `<`,
it read the shape as libxml2 does and missed it too.

## The change

`_read_doctype` in `content.py` records which general entities are `unsure`: an external one, one
declared inside a parameter entity's text, and one declared after any parameter entity reference
in the subset. `plain_xml` takes a `strict` flag. With it, `XmlEntityUnread`
(`xml entity unread`) is raised in either case:

- the part uses an `unsure` entity, meaning its text reaches one through the expansion;
- the part has a DOCTYPE and its read text, after comments, instructions, and CDATA are removed,
  still holds a reference to a name other than the five predefined ones (`lt`, `gt`, `amp`,
  `apos`, `quot`).

Only the two Office paths pass `strict`: `_office_readings` and `odf_text_views` in `odftext.py`.
Generic XML, such as a feed, an SVG, or a `pom.xml`, is read with the one reading as before.

The reason is a `ContentLimit`, so it ends the unit before its views are scanned, as
`word field part unread` does. Findings from units scanned before it are kept, and the verdict is
incomplete under every policy.

What it does not hold, by design:

- A part that declares an `unsure` entity and never uses it.
- An entity declared before the first parameter entity reference, which both parsers read alike.
- A reference inside CDATA or a comment, which is not a reference.
- A part with no DOCTYPE, whose `&amp;` and character references are ordinary.

## Moved verdicts

`probe_detection_gaps.py`, against PR A's head `b707796`. The cases are listed by their probe
label.

| Case | `b707796` | This change |
| --- | --- | --- |
| standalone, a parameter entity binds the name first | clean (`OPEN`) | incomplete |
| after an external parameter entity, splitting a word | clean (`OPEN`) | incomplete |
| undeclared, under an external DTD | clean (`OPEN`) | incomplete |
| declared after an external parameter entity | noted | incomplete |
| an external entity splits a word | noted | incomplete |
| an external entity in ordinary text (was "benign") | clean | incomplete |

Four cases were added. **Direct** on `b707796`:

| Added case | `b707796` |
| --- | --- |
| declared after a parameter entity, splitting a word | clean |
| an undeclared name after a parameter entity | clean |
| declared inside a parameter entity | noted, as on `ac22c93` |
| declared before a parameter entity (benign twin) | clean |

The first three are incomplete on this branch. The benign twin stays clean. Three `OPEN` entries
were removed, and the probe exits 0.

The external entity in ordinary text (`Compare all &x;quarters`) is the cost. It is benign, and
it is now held. No reader shows the same text for it, and office suites write no DOCTYPE.

## Installed files

`scan_bytes` from `b707796` and from this tree, with a copy of the shipped rules, over the 248
files of the DOCTYPE record's sweep. That covers every file under `/usr`, `/etc`, `/opt`, and
this repository with an internal subset, `<!ENTITY`, or `<!ATTLIST`, plus every installed Office,
OpenDocument, and EPUB package. **0 files differ** in verdict, reason, or findings: 235 clean,
7 block, and 6 advisory on both trees. None of the installed Office or OpenDocument packages has
a DOCTYPE.

## The bar

| Check | Result |
| --- | --- |
| `docs/research/probe_detection_gaps.py --verify` | passed, moved as above |
| `docs/research/probe_ooxml_reader_agreement.py` | `MISS 0, wide 3, ok 102`, line for line the same output as `b707796` run the same way (python-docx, openpyxl, and python-pptx importable) |
| `docs/research/probe_odf_reader_agreement.py` | `MISS 0, wide 3, ok 31` |
| `docs/verification/check_worst_case_timing.py` | passed, 122 inputs; slowest 6.5 s (`pdf-encrypt-tokens.pdf`); the XML inputs keep their verdicts |
| `yara-gate conform` | 157 fixtures, 471 checks, 0 changed verdicts, 0 changed findings |
| `scripts/record_pages_demo.py --baseline web-demo/recordings.json` | no recorded outcome changed (156 scenarios, 3 policies) |
| installed-file sweep | 248 files, 0 differ |

Also run: `ruff check` and `ruff format --check`, `mypy --strict src scripts`,
`check_text_controls.py`, `check_doc_links.py`, and five Office, OpenDocument, and conformance
test files (373 passed).

The new tests hold nine shapes incomplete through `scan_bytes` and `plain_xml(strict=True)`,
plus one OpenDocument part. The same `plain_xml` call without `strict` reads each part. Five
benign twins are read. On `b707796` the three shapes the review found scan clean, and the
backstop tests cannot run there because `strict` does not exist on that head.

## What was not established

- **No reader view of the held part.** A reader that fetches external entities could show text
  the gate never reads, so the part is held rather than read. The consumer sees an incomplete
  scan, not a finding.
- **Real documents.** No Office or OpenDocument file seen on this machine has a DOCTYPE, but that
  is one machine, not a production false-positive rate. A generator that writes entities into
  Office parts would be held.
- **Microsoft Word was not run.** LibreOffice refuses a Word part that has a DOCTYPE.
