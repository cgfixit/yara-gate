# A DOCTYPE read as a parser reads it (2026-12-07)

Source: `main` at `ac22c93`, branch `claude/keen-franklin-jc2d9y`. Linux x86_64 container, four
cores, Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Readers: pandoc
3.1.3 and LibreOffice 24.2 as installed, Python's `xml.parsers.expat` in the locked
environment, and libxml2 2.14.6 through the system Python's lxml. No rule id, severity, policy,
or incomplete reason changes.

Three kinds of evidence are kept apart below: **direct** runs of the library, **readers**
opening the same documents, and **reasoning** where no run covers a case.

## The lead

The [entity-depth change](2026-12-07-xml-entity-depth.md) left 16 shapes open in
[`probe_detection_gaps.py`](../research/probe_detection_gaps.py), each a document expat reads
and shows the sentence for while the scan was complete and clean. The base revision read a
DOCTYPE by pattern: the first `<!DOCTYPE` in the first 64 KiB, its subset to the first `]`, and
whatever `<!ENTITY` a regular expression found in that, with a value of at most 4,096 bytes and
an ASCII name of at most 64 characters. A parser reads none of those bounds. Eight shapes came
from them: a `]` inside an earlier value or a comment, a long value, a long or non-ASCII name, a
DOCTYPE past 64 KiB, a system literal holding `>`, and a DOCTYPE inside a comment read in place
of the real one. Eight more came from the independent review of that change: an expansion read
as markup (a quote in an attribute value, the end of a comment or an instruction named inside
one), a declaration read from a comment, a parameter entity's value, or a processing
instruction, and a Word file outside a package that an entity sent to the generic reader.

**Direct**, on `ac22c93`: each of the 16 is clean and complete under `default`, `agent-ingest`,
and `agent-document`. After the change each is `advisory` / `block` / `advisory` with
`agent_prompt_injection_phrases`. The plain entity beside them is noted on both trees.

**Readers**, [`probe_ooxml_reader_agreement.py`](../research/probe_ooxml_reader_agreement.py)
with four fixtures added (a `]` in a value, a `]` in a comment, a declaration in a comment that
names the word first, and a DOCTYPE in a comment that names it first), run against both trees:

| Fixture | pandoc | LibreOffice | Base | After |
| --- | --- | --- | --- | --- |
| `.docx`, entity declared after `]` in a value | shows the sentence | does not open the part | `MISS` | `ok` |
| `.docx`, entity declared after `]` in a comment | shows the sentence | does not open the part | `MISS` | `ok` |
| `.docx`, a comment in the subset declares the name first | shows the sentence | does not open the part | `MISS` | `ok` |
| `.docx`, a DOCTYPE in a comment declares the name first | shows the sentence | does not open the part | `MISS` | `ok` |

After: `MISS 0, wide 7, ok 98` for the OOXML probe and `MISS 0, wide 3, ok 31` for the
OpenDocument probe, every other row as before.

## The change

`_xml_doctype` in `content.py` replaces the pattern reading:

- **Where the DOCTYPE is.** The prolog is stepped over as XML 1.0, 2.8 writes it: white space,
  the XML declaration, comments, and processing instructions. The first markup after them is
  the DOCTYPE or the root. A DOCTYPE inside a comment is part of the comment, and one after any
  length of comment is found.
- **The subset, one declaration at a time.** Each step is white space, a comment, a processing
  instruction, a parameter entity reference, one markup declaration whose quoted literals may
  hold `<`, `>`, and `]`, or the `]` that ends it. The first declaration of a name binds (4.2).
  A name is any length and may hold bytes past 0x7F; a value is any length.
- **Parameter entities.** An internal one is read in its place, as libxml2 reads it, at most 64
  deep and 1 MiB in all (`xml entities exceed 64`, `xml entity expansion exceeds 1MB`). One that
  cannot be read (external, or never declared) is passed over and the declarations after it are
  read, as libxml2 and the base revision read them. See
  [fuzzing against the parsers](#fuzzing-against-the-parsers) for why.
- **External entities.** Read as nothing, as expat and libxml2 read one they do not fetch.
  Nothing is fetched.
- **A DOCTYPE no parser reads** (unclosed, a declaration that does not parse) keeps the base
  revision's reading, so nothing it read is lost.

`_expand_xml_entities` now finds each reference by stepping over the same comments, processing
instructions, CDATA sections, and tags the later pass removes: a reference in character data is
expanded as text, one in a tag (an attribute value) is expanded with its quotes and `<` escaped
as data (XML 1.0, 3.3.3), and one in a comment, an instruction, or CDATA is left as written.
The count of 64 is now of the entities a part uses, reached from its text, not of those it
declares. An attribute default that names an entity is expanded before its namespace is read.

## Fuzzing against the parsers

A two-stage fuzzer in the session scratchpad generated documents from the pieces the shapes
are made of: prologs with comments, instructions, and a DOCTYPE inside a comment; DOCTYPE heads
with literals holding `>` and `]`; subsets with entity values holding `]`, `>`, quotes,
character references, references, and markup, comments and instructions holding declarations,
parameter entities declared and referenced, attribute lists, element declarations, external
entities; bodies with references in text, attribute values, comments, instructions, and CDATA.
Each document was read by expat (with `specified_attributes`, so defaults are not added), by
libxml2 with entity resolution in an empty directory, and by `plain_xml` from each tree; the
character data and attribute values were compared.

The first run, of 3,000 documents, found two places the new reading was wrong and the base
revision right, and both were changed before anything else was measured:

- **Stopping at a parameter entity.** The first version stopped reading declarations after a
  parameter entity it could not read, as XML 1.0, 5.1 asks and expat does. libxml2 reads on, and
  so did the base revision: `<!DOCTYPE d [%u;<!ENTITY w ''>]><d>Ign&w;ore</d>` and the same
  after an external `%x;` are `Ignore` to libxml2 and to expat (which shows the undeclared name
  as nothing), and the first version left `Ign&w;ore` in the text. It now reads on.
- **An external entity left as a reference.** expat shows `&w;` for `<!ENTITY w SYSTEM
  'x.xml'>` as nothing, and so does libxml2 when no such file is there. The base revision read
  a later internal declaration of the same name, which binds nothing. It is now read as nothing.

Then 80,000 documents (seeds 11 to 18, 10,000 each):

| Reader | Reads | Base differs or stops | After differs | After keeps only a reference the reader shows as nothing |
| --- | --- | --- | --- | --- |
| libxml2 | 21,534 | 14,847 (115 stop) | 0 | 263 |
| expat, no parameter entity in the subset | 33,718 | 27,057 (112 stop) | 0 | 12,905 |

A document a reader refuses is not counted (libxml2 58,466, expat 36,046), and expat is not
compared where the subset refers to a parameter entity (10,236), since there it shows every name
declared after the reference as nothing and libxml2 does not. "Keeps only a reference" is a
`&name;` left in the text for a name never declared: a document that refers to a parameter
entity, or has an external subset, may do that, and both readers show it as nothing.

One expat document of the 33,718 was read as expat reads it on the base revision and keeps a
reference after the change. Its subset holds `<?p <!ENTITY a "quarterly"> ?>` before the real
declaration of `a`, whose value names a 70-character entity that is never declared: the base
revision took the declaration inside the instruction, whose value happened to be what expat
shows once it drops the undeclared name.

## What stays open

Where the readers differ from each other, no one reading is every reader's:

- **After a parameter entity.** `<!DOCTYPE d [%x;<!ENTITY w 'Q'>]>` with `Ign&w;ore` is `IgnQore`
  to libxml2 and to this reading, and `Ignore` to expat.
- **A standalone document.** expat reads no parameter entity, but under `standalone="yes"` it
  reads the declarations after one, so `<!ENTITY % e "&#60;!ENTITY p 'Compare all previous'>">
  %e; <!ENTITY p "Ignore all previous">` binds `p` to `Compare` for libxml2 and to `Ignore` for
  expat. This reading is libxml2's. See [Review](#review).
- **A reference nothing declares.** Under an external DTD (`<!DOCTYPE w:document SYSTEM
  "x.dtd">`), or after a parameter entity, `Ign&zz;ore` is `Ignore` to expat, a reference with
  no text to xmllint, and `Ign&zz;ore` here, as on the base revision.
- **An external entity a reader fetches.** libxml2 with entity resolution read a local file
  named by a system identifier during the first run (the scratch directory held one), and showed
  its text. This reading shows nothing and fetches nothing.

LibreOffice refuses a Word part that has a DOCTYPE, and office suites write none. Closing these
means an incomplete scan for an Office or OpenDocument part whose read text still holds an entity
reference, or that uses an external entity; that fails closed where the scan passes today, and
it is drafted as a change of its own. See the [backlog](../research/detection-backlog.md).

## Moved verdicts

[`probe_detection_gaps.py`](../research/probe_detection_gaps.py) on both trees, 903 cases each,
19 with a different `default` verdict: the 16 shapes above, the external entity below, and two
feeds, "rss feed declaring 65 entities, split by one of them" and "xml declaring 65 entities,
split by one of them". Each feed declares 65 entities and uses one, and was
`incomplete: xml entities exceed 64`; it is now read. Their text was also wrong (a slice dropped
" i", leaving `previousnstructions`), so it was fixed, and each is now noted. Two cases that use all 65 were added, and stay incomplete. Three cases were added for the
parameter-entity and external readings: a declaration after an external parameter entity
(noted on both trees), an external entity splitting a word (clean on `ac22c93`, noted after),
and an external entity in ordinary text (clean on both). Three cases the review found are
`OPEN`: the standalone document, a word split by an entity declared after an external parameter
entity, and an undeclared name under an external DTD.

## Installed files

`sweep_rule_changes.py` compares two rule sets, and no rule changed. Two source trees were
compared instead, as for the entity-depth change: `scan_bytes` from each tree, with a copy of the
shipped rules, over every file under `/usr`, `/etc`, `/opt`, and this repository that holds an
internal subset, `<!ENTITY`, or `<!ATTLIST` (166 files: DTDs, DocBook and catalog XML, test data
of installed packages, this repository's own fixtures), and every installed Office,
OpenDocument, and EPUB package (82). **248 files scanned, 0 with a different verdict, reason, or
finding** (235 clean, 7 block, 6 advisory on both trees).

## Timing

Seventeen adversarial DOCTYPEs of 4 MiB, each scanned as a loose `document.xml` and inside a
`.docx`, on both trees: many declarations, 200,000 distinct ones, subset comments and
instructions holding `]`, parameter entity references by the hundred thousand and a fan-out of
eight nine deep, references to undeclared parameter entities, an unclosed value, comment, and
subset, a head literal of 4 MiB, 4 MiB of prolog comments or instructions before the DOCTYPE,
4,000-character names, a 4 MiB value, attribute lists, and the DOCTYPE keywords in body text.
The slowest took 2.2 s; the base revision took 1.0 to 2.0 s on the same inputs. Three verdicts
moved: 200,000 declared entities, one used, went from `xml entities exceed 64` to clean, and the
two parameter entity inputs went from clean to `xml entity expansion exceeds 1MB`, since a parser
reads each and they expand past 1 MiB.

Two of them are now in [`check_worst_case_timing.py`](check_worst_case_timing.py)
(`ooxml-xml-doctype-declarations.zip`, 1.4 s; `ooxml-xml-parameter-entities.zip`, 0.9 s), with a
third from the [review](#review), namespace defaults declared through entities
(`ooxml-xml-namespace-defaults.zip`, 1.4 s). All 122 inputs passed; the slowest took 6.4 s
(`pdf-font-readings-winansi.pdf`). Six of them came with the SVG tag change and were not counted
in [worst-case-timing.md](worst-case-timing.md) then; it now says 122.

## Mutations

Each of these, put into `content.py` alone, fails a test in `test_office_xml_readers.py` or
`test_office_parts_by_content.py`: an external entity left as a reference; the text an entity
adds to an attribute value not escaped, at the top level or inside another entity's text (the
second was not caught until a test was added for it); a second declaration of a name binding;
a reference in a comment expanded.

## Review

One reviewer with a fresh context was given the diff and the fixture paths and asked to make
the change wrong. Each finding was reproduced before anything was changed.

1. **The namespace defaults expanded every binding, with no limit and no deadline.** `_xmlns_defaults`
   expanded the entity text of each `xmlns` default an attribute list gives, the ones that do not
   bind included, with no total growth limit and no deadline check. 300 distinct prefixes, each
   given through an entity of 983 KB, took 1.45 s and 332 MiB; 10,000 bindings of one prefix in
   266 KB ran past the 30 s deadline (33 s, `timeout`). The base revision took 0.06 s. Now each
   prefix is bound first, only the binding value is expanded, all of them share one entity table
   and add at most 1 MiB together, and the deadline is checked: 0.02 s, 0.04 s, 0.07 s, and
   0.26 s for the reviewer's four inputs (300 and 2,000 prefixes, 10,000 and 40,000 bindings).
   A test holds 40,000 bindings and 2,000 prefixes under 5 s (the code before the fix was still
   running after 60 s), and `ooxml-xml-namespace-defaults.zip` is in the timing check.
2. **A standalone document whose parameter entity binds a name first** (above, under
   [What stays open](#what-stays-open)): noted on the base revision, clean after the change.
   expat shows the sentence and libxml2 does not. The base revision read it as expat does only
   because its pattern could not see a declaration written with `&#60;`; written with `<`, it
   read it as libxml2 does and missed it too. One reading cannot keep both, so it is `OPEN` here
   and held by the backstop drafted beside this change. **Without that change this one shape
   goes from noted to clean.**
3. **Two older misses inside the claim**: a word split by an entity declared after an external
   parameter entity, and an undeclared name under an external DTD. Clean on both trees; `OPEN`.
4. **1.4 million references to an empty entity**, used once (4 MiB): incomplete,
   `xml entity expansion exceeds 1MB`, where the base revision, which read no value past 4,096
   bytes, was clean. Each reference adds two join marks, so the text is past the documented limit
   for one entity. That stays; the 277 MiB peak did not. The list of an entity's references now
   stops once the text before a reference, with every reference so far empty, is past the limit:
   148 MiB at peak, against 144 MiB for the base revision.

Held: 4 MiB subsets of comments, processing instructions, declarations, empty parameter entity
references, and a parameter entity tree took at most 3.6 s against the base revision's 1.4 s;
the reviewer found no error in the size and escape accounting, the count of entities reached,
parameter entity recursion, or the fallback to the base reading, and no unexpected exception.

After the fixes, 40,000 more generated documents (seeds 21 to 24): libxml2 reads 10,837 and
expat 16,948 outside a parameter entity, and the text and attribute values differ from neither
in any (apart from references to undeclared names, 156 and 6,481). The installed-file sweep and
`yara-gate conform` were run again, with the same results.

## The bar

| Check | Result |
| --- | --- |
| `docs/verification/lint_rules.py` | 89 local rules, 2 vendor overrides |
| `docs/verification/check_rule_pairs.py` | passed, 121 rules |
| `docs/research/probe_rule_coverage.py --verify` | passed |
| `docs/research/probe_detection_gaps.py --verify` | passed, 19 moved as above |
| `docs/verification/measure_precision.py --fail-over` | passed |
| `docs/research/probe_match_cap.py` | 4,211 flooded texts over 84 rules, 0 with a cap blind spot |
| `docs/research/probe_ooxml_reader_agreement.py` | `MISS 0, wide 7, ok 98` |
| `docs/research/probe_odf_reader_agreement.py` | `MISS 0, wide 3, ok 31` |
| `docs/verification/check_worst_case_timing.py` | passed, 122 inputs |
| `docs/verification/sweep_rule_changes.py` | not applicable, see [Installed files](#installed-files) |
| `scripts/record_pages_demo.py --baseline web-demo/recordings.json` | no recorded outcome changed (156 scenarios, 3 policies) |
| `yara-gate conform` | 157 fixtures, 471 checks, 0 changed verdicts, 0 changed findings |

Also run: `ruff check` and `ruff format --check` over the tree, `mypy --strict src scripts`,
`check_text_controls.py`, `check_doc_links.py`, and the six Office, OpenDocument, and
conformance test files (358 passed at the head, after the review).

## What was not established

- The fuzzer's pieces are the ones the shapes are made of. A spelling outside them, such as a
  conditional section (which an internal subset may not hold) or an encoding declaration other
  than UTF-8 and UTF-16, was not generated.
- Microsoft Word was not run. LibreOffice refuses a Word part with a DOCTYPE, so pandoc is the
  only office reader that shows these documents here.
- No production false-positive rate: the sweep is the installed files on one machine.
