# Memory a flood of entity and character references costs

Date: 2026-12-15. Base: `main` at `6abef11`. YARA-X 1.25.0, 89 bundled rules, Linux container
(4 cores, 16 GB), Python 3.12, no vendor packs. Every input is written for the run and holds no
payload: XML entity declarations whose text is `&b;` repeated (`b` is empty), and plain text or
a Word run made of the same three characters. Memory is the growth of the process's peak RSS
over the scan, or `tracemalloc`'s peak where marked.

## Observed

Each result was already right: every entity input below ended incomplete (`xml entity
expansion exceeds 1MB` unless the row names another reason, or `timeout` under the 30-second
default) and every plain input scanned clean. What it cost to get there was the defect.

| Input (scan of a docx unless named) | `6abef11` | Change |
| --- | --- | --- |
| `plain_xml`: a root entity naming 1 child of 500,000 references (1.4 MiB) | 62 MiB, read | 8 MiB, read |
| `plain_xml`: the same with 8 children (11.4 MiB) | 578 MiB, 3.2 s | 6 MiB, 0.75 s |
| 16 children (22.9 MiB part, 20 KB file), `--timeout 300` | 1,238 MiB, 16.1 s | 162 MiB, 8.4 s |
| 32 children (45.8 MiB part, 50 KB file), `--timeout 300` | 2,426 MiB, 31.7 s | 232 MiB, 16.0 s |
| 63 children (90.1 MiB part, 90 KB file), `--timeout 300` | 4,649 MiB, 52.0 s, `xml entities exceed 64` | 408 MiB, 30.5 s |
| 16 MiB `.txt` of `&b;` | 341 MiB, 4.4 s | 59 MiB, 4.1 s |
| 16 MiB `.txt` of `abc ` (control) | 40 MiB, 1.7 s | 41 MiB, 1.7 s |
| 90.1 MiB Word run of `&b;`, no DOCTYPE, `--timeout 300` | 2,263 MiB, 49.3 s, clean | 664 MiB, 47.5 s, clean |
| the same, default 30-second deadline | 1,982 MiB, `timeout` at 30.0 s | 567 to 579 MiB, `timeout` at 32.7 to 33.7 s |
| 90.1 MiB Word run of `abc ` (control) | 305 MiB, 17.4 s | 305 MiB, 15.6 s |

Two causes, both a fixed cost for every reference:

- `_XmlEntities.reach` listed the references of every entity a reference leads to before
  `size` counted whether the result fits. One entity may list about half a million before its
  own text passes 1 MiB, each as a tuple of some 170 bytes, and a part may use 64 entities.
- `html.unescape` gives each reference its own entry in a list it joins at the end, some 55
  bytes for an `&b;` it leaves as written: 74 MiB (`tracemalloc`) for 4 MiB of them. The
  `html-unescaped` view of every text unit, and the Word, OpenDocument, feed, and hidden-HTML
  readers, call it on whole runs and nodes. A real reference such as `&lt;` costs a quarter
  of that, because its one-character result is shared.

## The change

- `reach` adds up, as it walks, what each entity it finds adds wherever it is expanded: its
  text less its references, and two join marks for each. A reference expands every entity
  it leads to at least once, so once that sum passes 1 MiB the existing check on the
  reference's whole size would refuse it too; the walk stops there with the same reason,
  before it lists any more. Nothing it finds is counted as reached until the walk ends, so
  every entity in `reached` has everything it leads to there too, and a later walk (the
  namespace defaults reader catches the limit and goes on to the next value) walks on past
  them instead of leaving `size` to list a subtree no walk counted.
- An entity's references are kept as three integers each in an `array('i')` (start, entity,
  in a tag), 12 bytes in place of the tuple.
- `unescape_html(text, budget=None)` in `content.py` gives `html.unescape`'s result read in
  pieces of 256 KiB cut just before an `&`. In the pattern `html.unescape` uses
  (`&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)`, read from this interpreter) no
  reference holds an `&` after its first character, and a named reference is resolved from
  its own match alone, so a cut there changes nothing. Every whole-run and whole-node call in
  `content.py`, `htmlhidden.py`, and `odftext.py` goes through it, and the deadline is looked
  at between pieces wherever the caller has a budget. The call that unescapes one matched
  reference in `htmlhidden.py` is left as it was.

What a part reads and which parts are refused are unchanged. The reason can differ for a part
that breaks two limits: one whose entities pass 1 MiB of their own text before the walk meets
an entity leading back to itself, or a 65th entity, now stops with `xml entity expansion
exceeds 1MB` in place of `xml entity refers to itself` or `xml entities exceed 64`, as a part
with one entity of more than 1 MiB already did. The 63-child row above is one.

## Deadline

The longest stretch between two looks at the deadline in a scan of the 90.1 MiB Word run of
`&b;` (`Budget.check` patched to time the gaps) was 23.3 s on `6abef11` and is 9.2 s with the
change. The 30.0 s stop on the base revision was the deadline falling on a check. The 9.2 s
stretch remaining is the `text_views` work between unescaping and the separator-joined
reading (JSON escapes, base64 runs, percent-encoding, folding) on 90 MiB of text; it was
there before this change and is not changed by it.

## Checks

- A differential fuzz of `unescape_html` against `html.unescape`: 24,000 strings built from
  reference fragments (`&`, `&amp`, `&notin`, `&#`, `&#x`, `&#62;`, `&#1114112;`, `&&`, `;`,
  `#`, digits, letters, spaces, `<`, non-ASCII), with the piece size set to 1, 2, 3, 5, 8,
  and 13 characters so that nearly every reference meets a cut, and one string of 1.7 million
  characters at the real piece size: 0 differences.
- `tests/test_office_xml_readers.py::test_entities_a_reference_leads_to_are_listed_only_until_their_text_passes_the_cap`
  (4 children of 300,000 references; `tracemalloc` peak 159.8 MiB on `6abef11`, 10.4 MiB
  with the change, bound 32 MiB) and
  `tests/test_text_fast_paths.py::test_unescaping_holds_memory_for_one_piece_of_references_at_a_time`
  (4 MiB of `&b;`; 74.1 MiB through `html.unescape`, 8.6 MiB through `unescape_html`, bound
  24 MiB, and the same text out).
- `pytest` over every reader test file (`test_htmlhidden`, `test_odf_ole_object`,
  `test_office_field_unread`, `test_office_parts_by_content`, `test_office_xml_readers`,
  `test_ooxml_ole_part`, `test_pdf_text_folding`, `test_pdftext`, `test_rtftext`,
  `test_text_fast_paths`): 793 passed before the two new tests were added.
- The same 636 installed files that contain `&` (506 Python, 83 text, 20 HTML, 12 XML, and
  reStructuredText and Markdown, from `/usr/share`, `/usr/lib/python3.12`, and the locked
  site-packages, each under 2 MiB), scanned in memory under `default` and `agent-ingest` with
  `6abef11`'s source and with the change, the same rules copy for both: 0 files differ in
  verdict, incomplete reason, rule id, view, offset, length, or member path (634 clean and 2
  blocked under `agent-ingest`).
- `yara-gate conform`: `CONFORM PASS: 161 fixtures, 483 checks, 0 changed verdicts, 0 changed
  findings`.
- `docs/research/probe_rule_coverage.py --verify`: passed.
- `docs/verification/check_worst_case_timing.py`: `PASS: 126 adversarial inputs, each exactly
  4 MiB`; no input changed verdict or reason against the run on `6abef11` the same day, and
  the slowest took 5.6 s.
- Ruff, `ruff format --check`, `mypy --strict src scripts`, and
  `check_text_controls.py` pass.

## Leads from the same pass, not taken

- `ScanPool`: a read-only review found no way for the pool to return a clean answer for a scan
  that did not finish, or one job's answer to another; the worker and limit items it found
  are a separate pull request.
- A `MemoryError` swallowed by a broad `except` in `_open_zip`, `_ole_encrypted`, or the VBA
  readers could read a zip as one unit or an encrypted file as plain under a worker's memory
  limit. A 49 MiB zip with one deflated instruction and 420 members with 60 KiB extra fields,
  scanned through `ScanPool` at `memory_bytes` from 2 GiB down to 128 MiB, blocked every
  time with its archive inspected. Not reproduced, so nothing was changed.
- `_project_bytes` in `heuristics.py` reads every member of a package again, with no size
  check of its own, when olevba finds a project it cannot read source from. `content_units`
  hands the outer file to the heuristics only after every member has passed the shared
  100 MiB and 500 MiB checks, and a member of 2 GiB was refused there with
  `archive member exceeds 100MB` at 73 MiB. Bounded by the shared checks, so dropped.
