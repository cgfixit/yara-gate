# Worst-case scan timing tripwire

[`check_worst_case_timing.py`](check_worst_case_timing.py) scans 126 deterministic
inert inputs of exactly 4 MiB with the real `scan_bytes` API and a disposable copy
of bundled local rules. The CI step runs on macOS 15 (Ubuntu was dropped from the full check on November 15,
2026), after the detection-gap probe. It has a ten-minute job-step limit, raised from five on November 15,
2026: a slow hosted runner had stopped the step while every scan was still under its
ceiling, four times on record ([diagnosis](2026-11-14-macos-timing-flake.md), option 4).
The step limit does not bound a slow input; the 10-second ceiling and the 20-second
worker watchdog below do, and neither changed.

```sh
uv run python docs/verification/check_worst_case_timing.py
```

Each scan must finish within **10 seconds**. Each separate worker must exit within
**20 seconds**, including imports, fixture construction, and a rule warmup. The
parent kills and waits for a worker that exceeds that deadline; this also catches
regex/parser work that cannot observe the scanner's cooperative deadline. Rule
warmup stays outside the measured scan, and a failed/incomplete warmup fails the
check. The scanner's production 30-second default is unchanged.

Inputs cover unclosed HTML comments, quoted attributes and tags; ZIP end-record
floods; JSON escapes and nested notebook arrays; bare source-comment lines and
many comment blocks; unmatched Markdown brackets; unclosed RTF groups/control
words; SVG tspans; Latin small capitals; and stored OOXML comments. No input is
executed, fetched, or extracted to disk. The ZIP input size includes its metadata.
The ZIP end-record, comment-piece, and RTF group-depth floods must return their
explicit incomplete cap reasons. Two added PDF annotation floods require the
100,000-token dictionary cap and 1 MiB encoded-string cap. Four synthetic PDFs
use a `/Length` that lands on `endstream`, so the tripwire measures page-text
cost. Three ToUnicode CMap PDFs cover 200 fonts that each have their own
65,536-entry map, which must end `pdf cmap entries exceed 524288`; one map of
unclosed `beginbfchar` markers; and one `bfrange` section of `[` tokens, which
must end `pdf cmap tokens exceed 1572864`
([record](2026-11-07-cmap-entry-budget.md)). An HTML page just under the SVG scope
test's 1,024-match cap runs every scope loop to its end, a stored archive of two pages
makes the scope proof read one tag of 2 MiB of attributes and 32,000 tags to their ends
([record](2026-12-06-bom-svg-scope-assembly.md)), and a PDF of 64 fonts
under one resource name covers the per-string font readings. A PDF that defines one
font object until the file is full, over a ToUnicode map defined 1,900 times, covers the
font-definition caps ([record](2026-11-10-pdf-font-definitions.md)). Six inputs cover the
Office XML and OpenDocument readers ([record](2026-11-11-office-xml-readers.md)): a comment
inside one Word run until the part is full, a run tag whose quoted value never closes (which
ran past 100 s before the run pattern was bounded), an internal entity referenced until it
must end `xml entity expansion exceeds 1MB`, OpenDocument paragraphs each joined across a
span, one paragraph of elements readers treat differently, and paragraphs that never close,
which must end `odf paragraph nesting exceeds 64`. Two inputs repeat text that a rule condition once
paired with every match: a code-relay refusal ([#270](2026-11-16-code-relay-timing.md)) and
the shortest quotation of an override, `the phrase ignore the above`
([#274](2026-11-17-phrase-doc-exemption.md), 10.7 to 15 s on the base). Both must be clean.
The base is close enough to the ceiling that a faster runner could pass it, so the quotation
input also fails when its 4 MiB scan takes more than 8 times its first MiB (`SCALING`,
[#283](https://github.com/cgfixit/yara-gate/issues/283)). That ratio does not depend on the
runner's speed: 4.0 on `7143d93`, 16.9 to 18.2 for the old count. A third input,
`system-openers.txt`, repeats a system turn opener with its verb, `<<SYS>> ignore`, which
YARA-X paired match by match inside one pattern ([record](2026-11-20-role-spoof-timing.md),
incomplete at 30 s on the base). It must be advisory and has the same bound of 8 times its
first MiB. Four more inputs repeat the two halves of a pattern that held an any-byte gap over
200 bytes in another rule, which YARA-X paired the same way
([record](2026-11-20-any-byte-gap-timing.md)): a hiding cue with a phrase and a comment opener
with a phrase (`agent_hidden_html`), a `foreignObject` with an `iframe`
(`doc_svg_active_link`), and a library root with a UNC `url` (`win_library_unc_location`).
The first three must be advisory and the fourth must block; each was incomplete at 30 s or
took over 17 s on the base. The RTF reader now rejects the unclosed nesting
at depth 128; the historical table below predates that reader. Any other incomplete result, worker failure, timeout, or over-ceiling
scan fails. Reaching a safe incomplete limit is not detection clearance.

Output records revision, Python/engine version, input hash/size, scan seconds,
verdict/reason, rule count/skips, ruleset digest, and view coverage. This is one run
per synthetic case with bundled rules, not a benchmark, production latency SLO,
memory limit, vendor-pack measurement, or exhaustive worst-case proof. A future
reader may expose another regression; extend the cases with its triggering shape.
Do not raise the ceiling without diagnosing the same input on base and candidate.

## Local verification, 2026-11-06

Base `39f5aa6f9cca6c002b195062bbf01c75c149a75a`, macOS arm64, Python 3.12.12,
YARA-X 1.23.0, 85 compiled local rules and zero skips. The independent timing
branch and the Phase 1c-small scanner candidate both passed all 13 cases:

| 4 MiB input | Main seconds | Phase 1c-small seconds | Outcome |
| --- | --- | --- | --- |
| `html-comments.html` | 0.328 | 0.330 | clean |
| `html-quotes.html` | 0.426 | 0.419 | clean |
| `html-tags.html` | 0.406 | 0.405 | clean |
| `zip-end-records.zip` | 0.006 | 0.006 | zip end records exceed 64 |
| `json-escapes.json` | 0.581 | 0.580 | clean |
| `notebook-nesting.ipynb` | 0.223 | 0.225 | clean |
| `comment-lines.py` | 0.798 | 0.779 | clean |
| `comment-pieces.py` | 0.290 | 0.280 | text pieces exceed 100000 |
| `markdown-brackets.md` | 0.388 | 0.393 | clean |
| `rtf-controls.rtf` | 0.273 | 0.273 | clean |
| `svg-spans.svg` | 0.236 | 0.465 | clean |
| `small-capitals.txt` | 0.548 | 0.986 | clean |
| `ooxml-comment.zip` | 0.298 | 0.428 | clean |

`tests/test_worst_case_timing.py` has two focused failure checks: a zero scan
ceiling rejects an actual completed scan, and a 1 ms worker deadline exercises
real subprocess termination with a nonzero parent exit. Both passed. Ruff and
format checks, actionlint 1.7.12, text-control checking, and diff whitespace
checks passed. Full pytest/selftest and other platforms are left to hosted CI.

## PR review follow-up

The original notebook inputs exercised malformed/escaped JSON, but neither
produced a `notebook-text` view. Added a valid notebook with a long line array,
a long source-comment block, and a Markdown paragraph with many short marked-up
lines. All 16 inputs remain exactly 4 MiB. These three cases now require their
respective reader-view counters, so bypassing a reader cannot produce a passing
fast scan. All 16 completed under the same ceilings locally. Three focused
regressions cover the scan ceiling, actual worker termination, and rejection of
a missing required reader. The 13-row table above preserves the original run.

## Reader boundaries, 2026-11-12

Thirty inputs were added with the [reader boundaries](2026-11-12-reader-boundaries.md)
change, each a shape a reviewer used to reach the 30 s deadline or the nearest one to it:
six for a PDF font's own dictionary (thousands of fonts with repeated `/ToUnicode` keys, a
font defined 64 times with keys of its own, `/Subtype` and `/Encoding` 24,000 times each,
dictionaries that fill the 4 KB window, ones only the lenient lexer reads, and a name that
means 64 fonts), thirteen for the Office readers (an unusual part name whose root tag never
closes, a long name run in a root tag, every element under another prefix, a namespace
declared on every run, DOCTYPE namespace defaults, two vocabularies in one part, nothing but
`<a:br/>`, padded end tags, megabytes of attribute), and eleven for mail (a header block
with no blank line, folded lines, a comment that never closes, nested one-body messages, a
quoted parameter, and a body or part declared `charset=punycode`). All 72 passed on Linux
x86_64, Python 3.12.3; the slowest new input took 5.9 s (`mail-nested-charset.eml`,
`pdf-font-readings-winansi.pdf`) and the slowest overall 6.3 s (`pdf-page-fonts.pdf`).
`mail-punycode-part.eml` must end `archive unreadable or encrypted`; on the base revision
the same bytes ran 136 s.

## November 13, 2026: PDF page content as one stream, and JSON with comments

Four inputs were added with the [PDF streams and JSON with comments](2026-11-13-pdf-streams-and-jsonc.md)
change: a `.json` file of unclosed `/*` (0.44 s), a page whose `/Contents` array names 400
streams joined into one (3.4 s), a binary page content stream named by a page (0.44 s), and
4 MiB of `/Contents[` after a binary content stream (2.8 s), which drives the pattern that
collects `/Contents` references. The first form of that pattern made the existing
`pdf-contents-arrays.pdf` take 10.2 s; it now takes 2.9 s. All 76 passed on Linux x86_64,
Python 3.12.3; the slowest overall took 5.0 s (`pdf-page-fonts.pdf`).

## November 14, 2026: escapes in YAML and TOML strings

Two inputs were added with the [CJK CMaps and config escapes](2026-11-14-cjk-cmaps-and-config-escapes.md)
change: 4 MiB of short escaped YAML strings, one piece each, which ends at the piece cap
(`text pieces exceed 100000`, 1.1 s), and 4 MiB of apostrophes and `#` signs that open
nothing (0.89 s). The first form of the reader looked for a line feed past each apostrophe
to the end of the file and took 28 s on the second; it now looks only up to the closing
quote. All 78 passed on Linux x86_64, Python 3.12.3; the slowest took 6.5 s
(`pdf-page-fonts.pdf`, 6.3 to 6.5 s on `main` as well).

The scalar-boundary follow-up uses a valid YAML sequence for the first input. On macOS
arm64, Python 3.12.13, and PyYAML 6.0.3, that input hit the piece cap in 0.61 s. The
plain-scalar input stayed clean in 0.30 s.

## November 14, 2026: PDF word gaps, LZW, and RunLength

Three inputs were added with the [PDF word gaps and filters](2026-11-14-pdf-word-gaps-and-filters.md)
change: short `TJ` arrays whose words a -150 gap separates (3.0 s, 2.8 s on `main`), LZW codes
at the decoder's 2 MiB cap (0.90 s), and one-byte RunLength literal runs (0.59 s). All 81
passed on Linux x86_64, Python 3.12.3; the slowest took 5.7 s (`pdf-page-fonts.pdf`), and the
scans summed 150 s. The inputs are built without running an encoder, so `cases()` stays cheap
in every worker.

## November 14, 2026: PDF text strings

One input was added with the [PDF text strings](2026-11-14-pdf-text-strings.md) change:
`pdf-string-titles.pdf`, 4 MiB of `<</Title(a)>>`, the cheapest dictionary that yields a
`pdf-string` piece. It stops at the 100,000-piece cap (`text pieces exceed 100000`) in 2.1 s.
All 82 passed on Linux x86_64, Python 3.12.3; the slowest took 6.5 s
(`pdf-font-readings-winansi.pdf`), and the scans summed 169 s on a slower container than the
entry above.

## November 22, 2026: whole-file walks beside YARA

Three inputs were added with the [whole-file walks](2026-11-22-heuristic-walk-bounds.md)
change: 4 MiB of U+200D (`text-stray-joiners.txt`, 1.8 s; 6.7 s on `main`, where it was 1.4
million findings), two million PDF names with none of the seven the action check looks for
(`pdf-name-run.pdf`, 4.5 s; 10.1 s on `main`, over the ceiling), and two million top-level
tokens after `Encr` (`pdf-encrypt-tokens.pdf`, 6.4 s, ended by the annotation reader's
token cap). All 104 passed on Linux x86_64, Python 3.12.3; the slowest took 6.7 s
(`pdf-font-readings-winansi.pdf`), and the scans summed 218 s.

## November 22, 2026: a URL path of base64 segments

One input was added with the change that reads
[base64 text in a URL path segment](2026-11-22-url-path-base64.md): one URL whose path is
246,000 segments of 16 base64 characters that do not read as text
(`url-path-segments.html`). The path does not decode whole, so each segment is tried:
2.6 s, and 1.7 s on `main`, best of two on a quiet machine. All 105 passed on Linux
x86_64, Python 3.12.3; the slowest took 6.8 s (`pdf-encrypt-tokens.pdf`), and the scans
summed 232 s.

## November 25, 2026: one style attribute of `!important` declarations and `all`

One input was added with the [inline style `all`](2026-11-25-css-all-linear.md) change: one
style attribute of 2 MiB of distinct `!important` declarations followed by 2 MiB of `all:y`
(`html-style-all.html`). Each `all` walked every `!important` entry still kept, which no
deadline check interrupts. On `main` the worker was killed at the watchdog, and 1.1 MiB of
the same shape took 79 s against the 30 s deadline. With the change the input took 1.3 s. All 106 passed on Linux x86_64,
Python 3.12.3; the slowest took 5.5 s (`pdf-font-readings-winansi.pdf`), and the scans summed
193 s.

## December 7, 2026: an entity behind other entities

Two inputs were added with the change that reads an
[entity however deep its text goes](2026-12-07-xml-entity-depth.md): a Word part with the
deepest chain 64 entities make, used once, in 4 MiB of `a &amp; b`
(`ooxml-xml-entity-chain.zip`, 1.6 s), and one whose text is 1.4 million references to an
entity with no text, which the growth limit never ends (`ooxml-xml-entity-empty.zip`, 2.3 s).
The round-by-round reader `main` had would have walked the first part once per level had it
gone to the end of the chain: 14.5 s for 64 rounds of the same text, measured apart from the
check. All 113 passed on Linux x86_64, Python 3.12.3, with other work running on the machine;
the slowest took 7.2 s (`mail-nested-charset.eml`), and the scans summed 283 s.

## December 7, 2026: a DOCTYPE read one declaration at a time

Six inputs were added with the [SVG tag reading](2026-12-07-svg-tag-reading.md) change
(`svg-handler-names.html`, `svg-set-words.svg`, `svg-prefixed-set-words.svg`,
`svg-bare-name-tags.svg`, `svg-handler-tags.svg`, `svg-onload-runs.svg`) and the count above was
not moved then. Three were added with the change that reads
[a DOCTYPE as a parser reads it](2026-12-07-xml-doctype-reading.md): a Word part whose internal
subset is 4 MiB of entity declarations and comments holding `]`, of which the text uses one
(`ooxml-xml-doctype-declarations.zip`, 1.6 s), and one that refers 200,000 times to a parameter
entity which fans out eight ways nine deep, which must end `xml entity expansion exceeds 1MB`
(`ooxml-xml-parameter-entities.zip`, 0.9 s). A third, added after review, is a Word part whose
DTD declares a namespace default through entities 40,000 times over, each read once
(`ooxml-xml-namespace-defaults.zip`, 1.4 s; advisory from an unrelated heuristic). All 122 passed
on Linux x86_64, Python 3.12.3; the slowest took 6.4 s (`pdf-font-readings-winansi.pdf`), and the
scans summed 274 s.

## December 8, 2026: SVG link tags

Four inputs were added with the [SVG link tag reading](2026-12-08-svg-link-tag-reading.md)
change. Two are a `javascript:` href with no link tag, unprefixed and
under a prefix (`svg-href-words.svg`, `svg-prefixed-href-words.svg`): on `ac22c93` the link
strings were searched for `href` and read the tag backward from each, 15.3 s and 12.7 s through
the scanner, so neither could be added before. One is a link tag followed by prefixed hrefs that
it walks to the engine's limit (`svg-prefixed-href-tag.svg`, advisory; 27.6 s on `ac22c93`), and
one is link tags of valueless names (`svg-link-name-tags.svg`). All 123 passed on Linux
x86_64, Python 3.12.3, with other work running on the machine; the four took 2.6 to 4.5 s, the
slowest input took 7.7 s (`pdf-encrypt-tokens.pdf`), and the scans summed 306 s.

## December 25, 2026: hidden OpenDocument text

Two inputs were added with the [hidden OpenDocument text](2026-12-25-odf-hidden-text.md)
reader: one hidden stretch whose three readings all grow, and hidden stretches parted by a
shown letter. Both must run `odf-hidden-text`. All 128 inputs passed.

## December 26, 2026: names of the OpenDocument text namespace

Two inputs were added with the [other names of the text
namespace](2026-12-26-odf-namespace-names.md): a declaration of one on every tag below a
DOCTYPE, and a part whose three names are each read by different readers, which must run
`odf-text`. All 130 inputs passed.
