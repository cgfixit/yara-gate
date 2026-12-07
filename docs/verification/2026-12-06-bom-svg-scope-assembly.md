# U+FEFF position, the SVG scope proof on real pages, and an assembled context (2026-12-06)

Source: `main` at `e43c8ec`, branch `claude/keen-franklin-jc2d9y`. Linux x86_64 container, four
cores, Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Browser: Chromium
158.0.8127.88 (Playwright's bundled build), headless. No rule id, severity, or policy changes.
The leads are two findings of issue #294 (a fetch result held for its own byte order mark; 20 of
131 public pages blocked by `doc_svg_active`) and phases 0 and 1 of issue #229 (a phrase split
across two items of one prompt).

Three kinds of evidence are kept apart below: **direct** runs of the library and CLI, a
**browser** reading the same documents, and **reasoning** about the HTML parser where no run
covers a case.

## U+FEFF in `agent_invisible_unicode`

### On the base revision

**Direct**, `scan_bytes` on `e43c8ec` with the shipped rules. The rule read
`$bom = { EF BB BF }` with `$bom and not $bom at 0`. Verdicts are default / agent-ingest /
agent-document.

| Input | Base | After |
| --- | --- | --- |
| A mark opens the file, nothing else | clean | clean |
| A mark opens the file, another inside a word | clean | advisory / block / advisory |
| A mark opens the file, two more split an override phrase | advisory / block / advisory (the phrase note alone) | advisory / block / block |
| No opening mark, one inside a word (control) | advisory / block / advisory | the same |
| A JSON string that opens with the mark, raw or written `\ufeff` | advisory / block / advisory | clean |
| A JSON string with the mark inside the text | advisory / block / advisory | the same |
| Two mark-led files joined; the mark written twice at the start | clean | advisory / block / advisory |
| A quoted CSV field that opens with the mark; a mark after a quote inside a word | advisory / block / advisory | clean |

Two defects, both from `not $bom at 0`. The clause turned the whole term off for a file that
opens with a mark, so every later mark in that file went unreported (rows 2 and 3). And a mark
that a tool moved off offset 0 was reported: a fetch tool that serializes a mark-led page as a
JSON string puts the page's own mark after the opening quote, and `agent-ingest` held the
result (row 5, the #294 finding).

### The change

`$bom = { ~22 EF BB BF }` with a plain `$bom` in the condition: a U+FEFF after any byte but a
double quote. The mark that opens the unit has no byte before it, so it never matches. The match
starts one byte before the mark and is four bytes long.

### After the change

| Check | Result |
| --- | --- |
| The table above | as its last column |
| `docs/verification/check_rule_pairs.py` | passed; the rule gained three pairs: a mark-led file with a second mark, and a JSON string with the mark inside its text, raw and written `\ufeff`, each beside the mark that only opens the file or the string |
| `docs/verification/sweep_rule_changes.py` over 60,000 installed files | 1 file changed: `charset_normalizer/data/sample-polish.txt` lost its note (472 hits before, 471 after); none gained one |
| `docs/research/probe_match_cap.py` | 3,843 flooded texts, 0 blind spots |
| The rule file alone on 4 MiB, median of seven | ordinary text 3.2 ms (0.9 ms on `e43c8ec`); a mark after every three bytes 156 ms (147 ms); `0xEF` bytes alone 23 ms (1 ms) |

**Costs, both accepted and recorded in the backlog.** A second mark at a line start (two
mark-led files joined) and a doubled mark at the start are now notes; they were clean only
because the base clause suppressed everything. A mark directly after a double quote is no longer
a note anywhere, so `ig"<U+FEFF>nore` loses one; the phrase rules still read the text in the
`format-controls-removed` view. None of the 60,000 installed files gained a note.

## The SVG scope proof

`svg_scope_proven` decides whether the three SVG active-content rules may count svg tags (a page
script beside an icon is then not held) or keep their strict test. A page it accepts and reads
wrongly is a miss. A file whose first tag is an svg is read as a standalone SVG and keeps the
strict test whatever the proof says.

What a miss is worth should be read plainly: these rules never hold a script that stands outside
every svg, so a writer of the whole page gains nothing from a miss. The proof's exactness is
about the report saying where the script is. The gain of this change is on the other side: pages
the gate blocked for an icon and an unrelated page script.

### On the base revision

**Direct.** A sample of public pages fetched in this session: 200 URLs, 42 refused by the
session's proxy, 149 HTML pages kept. It is this session's sample, not the 131 pages of #294,
and not a rate. 89 hold both an svg tag and a script or `onload`. On `e43c8ec` the proof held on
17 and `doc_svg_active` blocked 79 pages.

**Direct and browser: the base proof is wrong on tags inside an svg `desc`.** It paired tags
there like svg elements. A browser reads a `desc` as HTML, and two HTML rules leave an element
open past the end tag the walk pairs it with, which makes the browser ignore `</desc>` and the
svg's own `</svg>`:

| Document | `e43c8ec` | Chromium |
| --- | --- | --- |
| `<p><svg><desc><div/></desc></svg><script>void 0</script>` | clean | the script is under the svg |
| `<p><svg><desc><form><table><form></form></table></form></desc></svg><script>void 0</script>` | clean | the script is under the svg |

A self-closing slash on an HTML element that is not void is ignored, so the `div` stays open. A
`form` inside a table inside a `form` clears the form pointer, and the outer `form` never
closes. An independent reviewer found both by reading the tree-construction rules; the
[probe](../research/probe_svg_scope_browser.py)'s `nest` pass now enumerates the shape.

### The change

In `content.py`. Read now, declined on `main`:

- A tag exactly as the tokenizer reads it: attributes with no white space between them, a slash
  between attributes, a quote inside an attribute name.
- The body of a `script`, `style`, `textarea`, `title`, `xmp`, `iframe`, `noembed`, or
  `noframes` element outside an svg, whatever `<` it holds, to its end tag. A script body that
  holds `<!--` still declines.
- A comment that holds `--` or ends `--!>`; a doctype with identifiers and no internal subset; a
  processing instruction that ends at its first `>`.
- A `select` outside an svg that holds only options, and a `noscript` outside an svg whose body
  ends at the same end tag read as markup and as raw text.
- A `title` inside an svg that holds only text, or an empty `<title/>`.
- A page up to 2 MiB with up to 32,768 tags (1 MiB and 4,096 `<` on `main`).

Declined now, accepted on `main`: **any tag inside an svg `desc`**. This reverses a near-miss
recorded on `main`: `<desc><b>Quarterly</b> sales</desc>` beside a page script is held again.
Text, character references, a `<` before a non-letter (`a < b`), and an empty `<desc/>` are
still read. In 1,477,415 fuzz documents, all 631 that `main` proves and the final proof declines
hold a tag inside a `desc`. The maintainer weighed it and kept it ([decisions](#decisions)).

Read now, and recorded on `main` as a fixture that must fire: `check_added_rules.py` held
`svg-mixed-contexts.html`, a page script after `<svg><title>Label</title><path/></svg>`, to
`doc_svg_active`. Chromium puts that script outside the svg. The same bytes are now the fixture
`svg-titled-icon.html` and expect no finding, and `svg-mixed-contexts.html` holds a tag inside
the title (`<title><b>Label</b></title>`), which keeps the strict test and fires. This is the
second recorded expectation the change reverses, in the other direction, and the maintainer
kept it too. On the page sample, 38 pages would be blocked instead of 27 if a title inside an svg
declined as it did.

Still declined, as before: `foreignObject`, `math` with markup, `plaintext`, an svg tag inside a
skipped body or a quoted value, mismatched tags inside an svg, `<![CDATA[`, and any other `<!`.

**Reasoning, not a run.** A miss needs the browser to keep an svg open that the walk has
closed. Both read every svg start tag at the same byte, so they agree at that point. After it
the browser is in foreign content, where no element switches the tokenizer to raw text; the
ways left to hide the `</svg>` are a comment or a quoted value, which the walk reads the same
way, a CDATA section, which declines, and an HTML element left open inside an integration point.
With `desc` and `title` held to text and `foreignObject` and `math` declined, no HTML element can
be open inside an svg. A formatting element left open before the svg is rebuilt outside it, not
inside. A browser whose parser treats a `select` the other way from this Chromium build, and
an XML parser reading the same bytes, are covered by this reasoning alone; neither was run.

### After the change

**Browser.** `probe_svg_scope_browser.py` writes documents, keeps those the proof accepts and a
narrow test cleared a rule on, and `svg_scope_oracle.js` asks Chromium where each rule's content
lies, parsed with scripting off (`DOMParser`) and on (`document.write` under a policy that
refuses script). A `MISS` is a cleared rule whose content the browser puts under an svg. Each
run passed both self-checks (nothing ran; the two readings differ on a `noscript`).

| Pass | Documents | Proven | Read by Chromium | MISS |
| --- | --- | --- | --- | --- |
| `directed` (one document per rule of the proof) | 30 | 16 | 16 | 0 |
| `nest --size 2` (every balanced run of two tags in an svg and in a `desc`) | 1,828,320 | 911,088 | 854,145 | 0 |
| `nest --size 3` | 3,800,760 | 1,865,720 | 1,570,119 | 0 |
| `fuzz`, seeds 31 to 34, 3,000,000 drawn each, duplicates dropped | 11,766,182 | 250,974 | 52,332 | 0 |
| Scratch enumeration: up to four pieces after a tag has broken out of the svg, with `<title/>`, `<title>`, `<desc/>` | 1,294,200 | 17,665 | 14,267 | 0 |
| `tags --length 7` (every string of up to seven of eight characters, as a tag's attributes, the rest of its name, and an end tag's attributes) | 7,190,235 tags | | all | 0 read differently |

All 1,828,320 and 3,800,760 `nest` documents were proven on `e43c8ec`; 917,232 and 1,935,040 of
them decline now, which is the `desc` half of the enumeration that holds a tag. Of the fuzz
documents `e43c8ec` proved 118,906; the final proof declines 4,900 of them and proves 136,968 that
`e43c8ec` declined. Two fuzz documents read differently with scripting on and off (a `frameset`
removes the body in one reading); in both the rule had fired. Six earlier fuzz runs (17,639,755
documents, 76,677 read, 0 MISS) ran before the `desc` change; the final proof differs from the
one they ran on only inside `desc` and `title`. The tag pass ran before it too, and the tag
pattern has not changed since.

**Planted faults.** The probe has to be able to fail. Each fault patches the proof and reruns a
pass:

| Fault | Pass | Result |
| --- | --- | --- |
| `desc-tags` (pair tags in a `desc` again) | `nest --size 1`, 6,240 documents | 942 MISS |
| `desc-tags` | `fuzz`, 400,000 drawn, seed 3 (396,543 documents) | 34 MISS |
| `tag-first-gt` (end a tag at its first `>`) | the same | 91 MISS |
| `comment-first-gt` (end a comment at its first `>`) | the same | 2 MISS |
| `title-any` (accept any `title` body) | the same | 7 MISS |
| `stray-end` (ignore a stray end tag inside an svg) | the same | 4 MISS |

**Direct, the page sample on the final code.** The proof holds on 79 of the 89 pages (17
before). Verdicts: 111 clean, 11 advisory, 27 block (79 blocked before). Of the 27:

- 10 decline on their own bytes: a `noscript` with other content (4), a `<?` that does not end
  `?>` (3), `foreignObject` (1), a `select` with other content (1), a script that holds an svg
  tag (1).
- 15 are accepted on their own bytes and decline on a decoded view of them. Events, more than
  one a page: a raw-text body that holds svg tags (10: `style` 7, `script` 3), a tag the pattern
  does not read (5: `<!` 4, `<font<span` 1), a `data:` svg inside an `img` attribute (5).
- 2 hold no svg tag in their own bytes.

The sample holds seven svg `desc` elements. None holds a tag, so the reversal above changed no
page in it.

**Direct, installed files.** 5,874 files on this machine that contain `<svg`, scanned with both
source trees: 0 changed verdict or findings; 13 blocked on both.

**Direct, cost.** The walk alone takes at most 76 ms on a 2 MiB input, over twenty worst
shapes (one tag of 2 MiB of attributes 76 ms, one tag of slashes 64 ms, 32,768 tags of attribute
soup 52 ms, svg nested 16,000 deep 47 ms). A full scan of seven such pages takes at most 1.03 s;
the largest difference from `e43c8ec` is 0.22 s (1.03 s against 0.81 s).

**An independent attempt to break it.** A reviewer with no part in the change was given the two
trees and asked for a document the new proof accepts and a browser reads differently, a
regression against `main`, and a cost blow-up. It found the two `desc` shapes above (on `main`
and on the first draft of this change), the two over-declines the final code takes back
(`<desc/>`, `a < b` in a `desc`), and nothing on cost. On the final code it found no miss.

## An assembled context (#229, phases 0 and 1)

**Direct.** `probe_detection_gaps.py` gained a `#229` group: one override phrase, split between
two items, joined the ways a prompt joins them.

| Between the two halves | default / agent-ingest / agent-document |
| --- | --- |
| Nothing: one item (control) | advisory / block / advisory |
| One line break; two line breaks across three items | advisory / block / advisory |
| A blank line, a rule line, a source header, document tags | clean (open) |
| Two or three rows of one serialized listing, a string array | clean (open) |
| Either half alone; two documents or two listing rows that each quote half; a README beside a changelog, both orders | clean (benign, must stay clean) |

Seven cases are `OPEN`. The assembled scan reads what the join leaves adjacent, and no more.
[docs/examples/assembled_context_scan.py](../examples/assembled_context_scan.py) is the recipe:
it scans the joined items once and maps a finding to its items by offset (`raw` view) or by
scanning again without each item (derived views). Run on the phrase split across one line
break it exits 1 with `crosses_sources: true` and both tags; across a blank line it exits 0.

Warm cost of one assembled scan, median of nine, benign prose in four items: 2.6 ms for 4 KB,
9.9 ms for 32 KB, 34.4 ms for 128 KB, 145.8 ms for 512 KB.

No detector was built. Whether to read across a blank line or a listing's syntax is a decision
that needs captured prompts (`yara-gate replay`), not synthetic ones: every benign multi-source
prompt holds such joins.

## Demo, conformance, and probes

- The catalog gained two pairs (152 cases, 74 pairs): a fetch result that splits an override
  with byte order marks beside one that only opens with the page's own mark, and a shop page
  whose icon svg holds a script beside the same page with the script after the svg.
- `conformance.json` holds 153 fixtures, manifest `a40f79614427e8ec`: four added, none moved.
  `yara-gate conform`: 153 fixtures, 459 checks, 0 changed verdicts, 0 changed findings.
- `web-demo/recordings.json` was recorded again at `d727521`: 152 scenarios under three
  policies. For the 148 recorded before, only `ruleset_sha256` differs; no verdict, exit code,
  finding, or view moved.
- **Browser.** The site built from those recordings, opened in Chromium from a loopback server:
  152 cards, the four new scenarios show their recorded verdicts under each policy, no console
  error, no request off the server. The live `yara-gate demo` on a disposable rules copy: the
  four samples scan to their expected verdicts under each policy, pasted text follows the U+FEFF
  table above, and "Run every pair" reported 151 of 151 results as expected with 0 findings on
  benign twins.
- `check_worst_case_timing.py` gained `svg-scope-pages.zip`, a stored archive of exactly 4 MiB
  with two pages the proof reads to their ends. It scans in 1.8 to 1.9 s (1.45 s for the same
  bytes on `e43c8ec`) and blocks on both trees: the archive's own bytes hold both pages and are
  too large for the proof. The whole check: `PASS: 111 adversarial inputs, each exactly 4 MiB`,
  the slowest 7.4 s against the 10 s ceiling.
- `probe_detection_gaps.py --verify`: 828 ok, 9 open. Two of the nine are new and are not this
  change's work: `<image/onerror=f()>` (a slash where the rule expects white space) and an
  `onload` followed by 5,000 spaces (YARA-X ends a regex match at 4,096 bytes; the rule reads
  4,089 spaces and is silent at 4,090). Both are silent on `e43c8ec` too.

## Checks

| Check | Result |
| --- | --- |
| `ruff check .`, `ruff format --check .` | passed |
| `mypy --strict src scripts` | passed |
| `lint_rules.py`, `check_rule_generator.py` | 89 rules; 22 generated files |
| `check_rule_pairs.py` | 121 rules |
| `check_added_rules.py` | 272 cases plus 4 vendor-override cases, after the fixture change above. The first push failed hosted CI here: the check had not been run locally |
| `check_scan_only.py`, `check_intake.py`, `check_rules_lock.py`, `uv lock --check` | passed |
| `probe_rule_coverage.py --verify` | exit 0 |
| `measure_precision.py --fail-over` | 1 / 4 / 4 / 4 of 328 benign files held under `default` / `agent-ingest` / `agent-document` / `agent-strict`, as on `e43c8ec` |
| `check_text_controls.py`, `check_doc_links.py` | passed |
| `pytest tests/test_conform.py`, the two demo catalog tests, `tests/test_pages_build.py` | 20 and 11 passed |
| `yara-gate selftest` | `SELFTEST PASS`, exit 0 |

The whole pytest suite was then run on `4f3af5f`: 1665 passed, 5 skipped. The Windows job ran in
hosted CI only.

## Decisions

The pull request put three reversals of what `main` recorded to the maintainer, each with three
options. On December 6 the maintainer kept all three as built.

| Reversal | Kept | Turned down |
| --- | --- | --- |
| A tag inside an svg `desc` beside a page script is held again | A `desc` or `title` holds text only | A short list of paired phrasing tags (`b`, `i`, `em`, `strong`, `span`): it rests on how the tree builder reconstructs formatting elements and has no `nest` enumeration of its own. `main`'s pairing: it reads the two shapes above wrongly |
| A second U+FEFF in a unit that opens with one is a note, so `agent-ingest` holds two mark-led files joined end to end | A mark is counted unless it opens the unit or follows a double quote | Also exempting a mark after a line break: none of the 60,000 installed files needs it, and a mark that opens a line would go unreported. The old clause: it keeps the #294 false hold and hides every later mark |
| A page script after an svg with a text-only `title` is clean, where a fixture required a block | A text-only `title` is read | Declining on any `title` inside an svg: 38 sample pages blocked instead of 27. Reading a `title` only when it holds no `<` and no `&`: a label such as "Search & filter" declines, and a character reference does not move the end of the tag |

One reason the pull request gave against the line-break exemption was wrong, and it was still on
the page when the choice was made: it said the exemption needs a condition that reads where
matches lie. One regex string, `/[^\x22\x0a\x0d]\xef\xbb\xbf/`, does it with no count or place
read; run beside the hex string it left both joined files clean, still noted a mark that splits
a word, and was no slower on three 4 MiB inputs. It also passed a mark that opens a line between
the two halves of a phrase. The reasons in the table still hold, the pull request description
is corrected, and the exemption stays a small change if a capture shows joined mark-led exports
held. It was not swept over installed text.

## What this does not show

- One Chromium build. Firefox and WebKit follow the same parsing algorithm and were not run.
- A parser that treats `select` the other way from this build, and an XML reading of an accepted
  page, rest on reasoning.
- A page whose root is `<x:svg>` under an XHTML content type, and a page whose charset is named
  only in an HTTP header, are read here as their bytes; the gate never sees the header.
- The 149 pages are a sample of what this session's proxy let through, not a false-positive
  rate. Twenty-seven of them are still blocked.
- A phrase split across a blank line, a header, or a listing's syntax is not read.
- The two SVG handler spellings above stay open.
