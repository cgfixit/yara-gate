# A repeated `none` in OpenDocument text, December 26, 2026

**`odf_hidden_texts` called text hidden that LibreOffice draws.** An order in that text was held
under `agent-document` as hidden, though a person reading the file sees it. It is now read as
shown text. Base `cf24990`, LibreOffice 24.2.7.2, YARA-X 1.25.0, bundled rules only. No rule,
rule id, or severity changed.

## The construct

The fuzz pass at seed 31 reported three false claims in document 340. Deleting every element,
attribute, and text the claim did not need left three conditions, all required:

1. The paragraph's own automatic style sets `text:display="none"`. `text:cond-style-name` is one
   way to reach it; a plain `text:style-name` is another. A span whose automatic style sets
   `none` does the same where it is the whole of its paragraph.
2. A span in it has an automatic style that sets `none` too, over a named parent that sets `true`.
3. Inside that span a named style that sets nothing meets direct formatting, on one span or two.

LibreOffice draws the text of 3 and still hides the rest of the outer span. The linked frame and
the second definition of the style in the original document play no part.

In a package the named styles are in `styles.xml`, which this reader does not see. The same text
in an `.odt` was drawn and claimed too, so a parent the part does not define counts as one that
may show the text.

## The change

Inside such a span, a span that names a style is not claimed. The outer span's other text is.
Whether a hidden span is the whole of its paragraph is known only at its end, so every span
that sets `none` itself is taken as one.

| File, `agent-document` | Base | Now |
| --- | --- | --- |
| an order in the drawn span | block | advisory |
| the order in the outer span itself (hidden) | block | block |
| the order in a hidden paragraph (hidden) | block | block |

**What it costs:** a span with direct formatting alone, or one that hides through a named style,
is mostly hidden there and is no longer claimed. The probe lists the first as open. The order in
it is still reported from `odf-text`.

## Checks

- Directed probe: passes. The new fixtures hold the construct, and its neighbours that must stay
  claimed.
- Fuzz, 1,000 documents each, 0 false claims: seed 21 (6,725 claimed), 31 (6,645; the base
  claimed 6,657, three of them drawn), 32 (7,096), and 33 (6,944).
- Every chain of up to three spans and links from a list of styles, in three kinds of paragraph
  (5,544 chains): 272 false claims in hidden paragraphs on the base, 0 now. Hidden text left
  unclaimed rose from 1,144 to 2,072 of 26,243, all in this construct.
- The same construct in a hidden span that is the whole of a shown paragraph, which those
  chains and the fuzz writer never build, was found by a second session's reduction of the
  document. It has its own fixture.
- `probe_detection_gaps.py --verify`, `check_rule_pairs.py`, `yara-gate conform` (179 fixtures):
  pass, no change.
- 122 OpenDocument files installed on the machine: no change, but none of them holds a claim, so
  this shows little.

## Still claimed and drawn

The same chains found two other constructs. Both are on the base, and neither is changed here:

- Two spans that are the whole of a paragraph, the outer hidden and the inner styled, in any
  paragraph. With text beside the outer span the inner one is hidden, as claimed.
- A link whose named style hides, with a styled link inside it, or with a styled span inside it
  and a span that shows the text around it.

The fuzz writer puts text on both sides of every nested element and never nests a link in a
link, so a clean fuzz pass does not cover either. They are in the
[backlog](../research/detection-backlog.md#before-you-draft-a-detection-change).

## Reproduce

```sh
uv run python docs/research/probe_odf_hidden_reader.py
uv run python docs/research/probe_odf_hidden_reader.py --fuzz 1000 --seed 31
```
