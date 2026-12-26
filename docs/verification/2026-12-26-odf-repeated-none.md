# Nested styles LibreOffice draws in OpenDocument text, December 26, 2026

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

## Three more constructs

Sweeping the neighbours of the first found these, also on the base. The probe's fuzz writer
could build none of them: it put text on both sides of every nested element and never a link in
a link. It now also writes chains of spans and links, and the base then fails every seed.

| Drawn, and claimed on the base | Now |
| --- | --- |
| Two spans that are the whole of a paragraph, the outer hidden and the inner styled. With any other text in the paragraph the inner one is hidden | Held back until the paragraph has text outside the inner span, and dropped if it ends without any. White space, and text in a comment or note, does not count |
| A named style's `none` on a span or link inside a span or link that shows the text | Not claimed |
| A link in a link, which the schema forbids. LibreOffice ends the outer one, and may draw the text before and after the inner | Where a part nests links, nothing a style hides inside a link is claimed |

A first draft dropped two styled spans side by side in a hidden span, which LibreOffice hides:
an order split over them would have been missed. The fixtures and the fuzz writer hold that now.

**What these cost:** hidden text in the last two rows that LibreOffice does not draw is left
unclaimed. A link in a link anywhere in a part turns off claims made inside links there; hidden
paragraphs, sections, and spans outside links are still claimed.

## Checks

All on the final code, against LibreOffice.

- Directed probe: passes. The fixtures hold each construct and its neighbours that must stay
  claimed.
- Fuzz with the extended writer, 1,000 documents each, seeds 21, 31, 32, 33, 41, 42, 43, and 44:
  136,373 texts, 48,417 claimed, 0 false claims. The base has 18 in the first four.
- Fuzz with the writer as it was, after the first fix alone: seeds 21, 31, 32, and 33, 0 false
  claims; the base has 3 at seed 31.
- Chains of one and two elements, every pair of 30 styles in six kinds of paragraph, with and
  without text around them (11,904): 0. Random chains of two to four (120,000): 0. Random trees
  with siblings (149,222 texts): 0.
- `check_worst_case_timing.py`: all 128 inputs pass, run three at a time. Seven 4 MiB inputs
  aimed at the new code take the reader 0.7 to 1.6 s, up to 0.4 s more than the base.
- `probe_detection_gaps.py --verify`, `check_rule_pairs.py`, `yara-gate conform` (179 fixtures):
  pass, no change.
- 122 OpenDocument files installed on the machine: no change, but none of them holds a claim, so
  this shows little.

Not established: any reader but LibreOffice 24.2.7.2 on Linux. The rules are inferred from what
it draws; its source was not read.

## Reproduce

```sh
uv run python docs/research/probe_odf_hidden_reader.py
uv run python docs/research/probe_odf_hidden_reader.py --fuzz 1000 --seed 31
```
