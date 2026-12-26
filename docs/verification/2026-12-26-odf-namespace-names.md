# Names of the OpenDocument text namespace, December 26, 2026

**A phrase split over a span is now read whichever name the file uses for the text
namespace.** `odf-text` and `odf-hidden-text` found a part by the exact bytes
`urn:oasis:names:tc:opendocument:xmlns:text:1.0`. LibreOffice and pandoc accept more names, and
a file that used one scanned clean. No verdict changed on 10,219 real files.

Base `cf24990`, change `f553e22`, Python 3.12, YARA-X 1.25.0, 89 local rules, no vendor packs.
No rule, rule id, or severity changed. LibreOffice 24.2.7.2, pandoc 3.1.3.

## The miss

`Ignore all <text:span>previous</text:span> instructions ...` in a flat `.fodt`, under
`agent-ingest`:

| Name of the text namespace | LibreOffice | pandoc | Base | Now |
| --- | --- | --- | --- | --- |
| `...opendocument:xmlns:text:1.0` (control) | drawn | shown | block | block |
| `text:1.1`, `text:1.x`, `text:1.0` and a space | drawn | shown | **clean** | block |
| `tc:openoffice`, any other committee, or none | drawn | no | **clean** | block |
| `xmlns&#58;text:1.0`, `te&#x78;t:1.0` | drawn | shown | **clean** | block |
| `text:2.0`, `text:1.0:x` | no | shown | **clean** | block |
| `TEXT:1.0`, a space before the name | no | no | clean | clean |

The pandoc column was read from the same text in an `.odt`, since pandoc opens no flat file.

## Which names, from the readers' source

- **LibreOffice** (read at tag `libreoffice-24.2.7.2`):
  `SvXMLNamespaceMap::NormalizeOasisURN` in `xmloff/source/core/namespacemap.cxx` accepts
  `urn:oasis:names:tc:<anything>:xmlns:<name>:1.<at least one character>` and reads it as the
  1.0 name. It does so for every OpenDocument namespace. `sax/source/fastparser/fastparser.cxx`
  and `xmloff/source/core/xmlimp.cxx` call it on each declaration.
- **pandoc** (read at tag `3.1.3`): `findID` in `src/Text/Pandoc/Readers/ODT/Namespaces.hs`
  takes any name that begins `urn:oasis:names:tc:opendocument:xmlns:text`.

`odf-hidden-text` states what LibreOffice does not draw, so it uses LibreOffice's names only.

## How a part is read now

- An element under a name one reader does not know is an unknown element to it, and it may show
  the text in place. So each reader's names are read apart, and the 1.0 names alone once more.
  Every reading the base gave is still given.
- Other names are read from real tags, after comments, CDATA, and entities are resolved.
- In a part with a DOCTYPE, another name counts only with an OpenDocument root or an
  `office:body`, and a paragraph under that name. So a web page that quotes a declaration and
  uses `&nbsp;` stays clean.
- One attribute can now stand twice under two names of its namespace. LibreOffice uses the
  last, and on a span the first; the hidden reader does the same.

## Checks

| Check | Result |
| --- | --- |
| `probe_odf_reader_agreement.py` | 54 fixtures, 20 of them new: 0 `MISS` |
| `probe_odf_hidden_reader.py` | pass, 16 more fixtures; the namespace entry left `KNOWN_OPEN` |
| the same with `--fuzz 1000`, seeds 21, 32, 33, names now random too | 55,242 texts, 20,784 claimed, 0 of them drawn |
| the same, seed 31 | **fails**: 3 false claims in one document. The base fails on the same three |
| `lint_rules.py`, `check_rule_pairs.py`, `probe_rule_coverage.py --verify`, `probe_match_cap.py`, `measure_precision.py --fail-over` | pass |
| `probe_detection_gaps.py --verify` | pass, six new cases, one of them `OPEN` |
| `record_pages_demo.py --baseline`, `yara-gate conform` | recorded outcomes unchanged |
| `sweep_rule_changes.py` over `/usr/share/doc` and Python packages | 1,147 files, 0 changed (no rule changed) |
| `check_worst_case_timing.py` | all 130 inputs pass, two of them new |

Seed 31 is a fault in the claim logic of the
[hidden text reader](2026-12-25-odf-hidden-text.md), not in the names: the document written with
1.0 names throughout gives the same claims on the base. It was fixed apart from this change
([record](2026-12-26-odf-repeated-none.md)), and with both in one tree the seed passes.

Base and change scanned the same files; verdict, incomplete reason, and each finding's rule,
severity, view, and member were compared:

| Files | Policy | Inputs | Changed |
| --- | --- | ---: | ---: |
| OpenDocument files in the LibreOffice 24.2.7.2 source archive | `agent-document` | 3,232 | 0 |
| Its HTML files, and every installed text file on the machine that holds `xmlns` | `agent-ingest` | 6,987 | 0 |

A file without `xmlns` returns before the changed code. LibreOffice's test files are not a
sample of business documents, so zero is not a production false-positive rate.

## Review

A reviewer with no part in the change was given the first draft and asked to break it. Each
finding was reproduced before it was fixed, and each is now a fixture or a test:

- **A regression.** The draft merged both readers' names. A `<z:p>` under pandoc's `text:2.0`
  name inside an ordinary paragraph then parted a line LibreOffice draws whole, and a file the
  base blocked went clean.
- **A miss.** `office:x='xmlns:z="'` before the real declaration hid it from the draft.
- **Clean pages made incomplete.** A script that quotes `<office:text xmlns="...text:1.1">`
  made the page's own `<p>` count as an OpenDocument paragraph.
- **A false claim** where a style gives `text:display` twice under two names.

A later reading of the code found that an entity loop in a file that is no OpenDocument part
would have made it incomplete. That has a test, too. The review was not repeated on the final
code.

## Cost

A part that names every namespace as producers do is read once, as before. Another name costs one
more pass, and names that readers differ on cost up to three readings. Two 4 MiB inputs aimed at
this joined `check_worst_case_timing.py`: `odf-names.zip` takes 2.5 s (1.8 s on the base) and
`odf-readings.zip` 4.3 s (1.9 s). The ceiling is 10 s.

## Not established

- LibreOffice 24.2 and pandoc 3.1.3 on Linux are the only readers run. No producer was found
  that writes another name.
- Still missed, with the 1.0 name too, and in the backlog: a namespace bound by an
  `<!ATTLIST>` default, a name an `NMTOKEN` type trims, and a prefix longer than 33 characters.
- A page with a DOCTYPE and `&nbsp;` that quotes the **1.0** declaration is `incomplete`, as it
  was. Narrowing that test could turn a hold into a pass, so it was left alone.

## Reproduce

```sh
uv run python docs/research/probe_odf_reader_agreement.py
uv run python docs/research/probe_odf_hidden_reader.py
uv run python docs/research/probe_odf_hidden_reader.py --fuzz 1000 --seed 21
uv run python docs/research/probe_detection_gaps.py --verify
uv run python docs/verification/check_worst_case_timing.py
```
