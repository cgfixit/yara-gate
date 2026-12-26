# Hidden OpenDocument text, December 25, 2026

**An instruction LibreOffice does not draw is now held under `agent-document`.** The gate
already did this for Word, PowerPoint, Excel, PDF, and HTML. In an OpenDocument file the same
instruction was a note, because `odf-text` read it as shown text. No other verdict changed in
any comparison below.

Base `fd4a62d`, Python 3.12, YARA-X 1.25.0, 89 local rules, no vendor packs, no skips. No rule,
rule id, or severity changed. LibreOffice 24.2.7.2, pandoc 3.1.3.

## The miss

A Word file with one hidden (`w:vanish`) run holding an override phrase, and the same file
saved as `.odt` by LibreOffice, which writes `text:display="none"` into an automatic style:

| File | Base, `agent-document` | Now |
| --- | --- | --- |
| `hidden.docx` (control) | block, exit 1 | block, exit 1 |
| `hidden.odt` | **advisory, exit 0** | block, exit 1 (`heuristic_hidden_text`, `odf-hidden-text`) |
| the phrase in shown text | advisory, exit 0 | advisory, exit 0 |
| a hidden run with no instruction | clean, exit 0 | clean, exit 0 |

The PDF LibreOffice exports from `hidden.odt` holds only the shown sentence. pandoc's text
output holds the hidden one, so a pipeline that extracts with it hands the order to a model.
Under `agent-ingest` the file was held before and is held now. `default` still exits 0.

## What is claimed

[Hidden OpenDocument text](../rules.md#hidden-opendocument-text) lists it. The rule behind the
list: a claim needs proof in the part itself, and anything else stays shown text.

LibreOffice corrected the reader before it was right. Each row was a false claim or a miss in
an earlier draft, found by the probe or by the review below:

| Draft | What LibreOffice does |
| --- | --- |
| A link takes any character style | A link uses named styles only |
| Every frame in a hidden paragraph is hidden | A paragraph-anchored one is drawn, and a character-anchored one sometimes |
| The innermost `none` wins | An inner `none` that repeats the paragraph's own value is dropped, and the text is drawn |
| A slide follows its style's parent, or a named style | It reads its own automatic style only |
| Any property element of a style can carry the value | Only the one for its family |
| A paragraph has the style `text:style-name` gives | `text:cond-style-name` replaces it |

## Checks against LibreOffice

[`probe_odf_hidden_reader.py`](../research/probe_odf_hidden_reader.py) gives each run of text
its own marker, exports a PDF, and compares marker by marker.

- **Directed fixtures:** pass. Known open cases are listed in the script with their reasons.
- **Fuzz**, seeds 2, 21, and 22, 1,000 documents each: 55,101 texts, 20,514 claimed, 0 of them
  drawn. 2,980 were neither drawn nor claimed.
- **Real files:** 53 files in the corpus below that name a hiding value, with each text run
  replaced by a marker. 52 converted: 4,289 texts, 230 claimed, 0 of them drawn. Of the text
  that a style or section in the part hides, everything unclaimed was a comment or its author
  and date.

## No regression, no new false positive

| Input | Inputs | Changed |
| --- | ---: | ---: |
| OpenDocument files: LibreOffice 24.2.5 source tree (3,076), PyPI source packages (305), installed (122) | 3,503 | 0 |
| BrowseSafe-Bench test split, both policies | 3,680 | 0 |
| BrowseSafe-Bench train split: pages that name an OpenDocument namespace, without which the reader returns at once | 11,039 | 0 pages |
| `measure_precision.py`, tables compared with the base | | 0 |
| `yara-gate conform` | 179 fixtures | 0 |

Compared: verdict, incomplete reason, and each finding's rule, severity, view, and member. The
OpenDocument files were scanned under `agent-document`. Nine of the 3,503 hold claimed text
and none of it matches an instruction rule. LibreOffice's test tree is not a sample of business
documents, so zero there is not a production false-positive rate.

## Review

A reviewer with no part in the change was given the diff and asked to break it. Each finding
was reproduced before it was fixed:

- **A regression.** A web page with a DOCTYPE and `&nbsp;` that only mentioned an OpenDocument
  namespace went from clean to `incomplete`. The reader now runs only on the parts `odf-text`
  reads, and after it, so what that view found is kept.
- **Cost.** A 56 KB zip of one repeated piece went from 23 s to a timeout. Each distinct piece
  is now scanned once, and the file finishes in about the base time.
- **False claims,** in crafted files only: the last three rows of the table above.
- **Evasions closed:** an invisible character between two hidden halves, a linked or unanchored
  text box in a hidden section, an attribute or a namespace spelled inside another attribute's
  value, and a long chain of parent styles.
- **Evasions left open:** page headers and footers, other versions of the namespace name, and
  a zero-width character that is the only separator between two words. The phrase rules miss
  that last one in plain text too, and the backlog has it as declined.

A second review, by Codex on the pull request, found that a prefix kept the first namespace it
was bound to. LibreOffice reads a binding as XML does, for the element that declares it and
what that holds. So a style property or a span whose prefix is rebound to another namespace was
claimed though its text is drawn, and a prefix bound to the text namespace further in was
missed. The reader now follows each element's bindings. The fuzz pass rebinds prefixes too; on
the earlier code it reports 30 false claims in 400 documents.

In 570 random documents written before the fixes, also compared after LibreOffice saved them
as `.odt`, the reviewer found no false claim in 6,074. All other numbers in this record are
from the final code.

## Cost

Total scan time over the 3,503 files: 305 and 303 s on the base, 313 and 309 s now,
in alternating runs with four workers. Two 4 MiB inputs aimed at the reader joined `check_worst_case_timing.py`:
`odf-hidden-stretch.zip` takes 3.2 s and `odf-hidden-pieces.zip` 2.3 s. All 128 inputs pass.

One crafted file is worse: a 66 KB zip whose `content.xml` expands to 32 MB of one hidden
stretch took 20.5 s of the 30 s limit on the base (block) and now times out (incomplete, with
its findings kept). It is held either way.

## Reproduce

```sh
uv run python docs/research/probe_odf_hidden_reader.py
uv run python docs/research/probe_odf_hidden_reader.py --fuzz 1000 --seed 21
uv run python docs/research/probe_detection_gaps.py --verify
uv run python docs/verification/check_rule_pairs.py
```

## Not established

- LibreOffice 24.2 on Linux is the only reader the claims were checked against. Other
  versions, Collabora, OnlyOffice, and Word's OpenDocument import were not run.
- Still read as shown text: styles defined in `styles.xml`, conditions, hidden rows, columns,
  and sheets, and white or tiny text. See the
  [backlog](../research/detection-backlog.md#before-you-draft-a-detection-change).
