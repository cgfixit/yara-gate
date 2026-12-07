# SVG active content: a start tag read as a parser reads it, documents under a namespace prefix, and a file of the word `set` (2026-12-07)

Source: `main` at `0d2bc8c`, branch `claude/yara-optimize-demo-stugon`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Browser: Chromium 158.0.8127.88
(Playwright's bundled build), headless. No rule id, severity, or policy changes. The lead is the
backlog row "An SVG handler in a page written with `/` before the attribute name
(`<image/onerror=…>`), or with 4,090 or more spaces before `=` on an `onload`".

Three changes came out of it. The first is the row. The second and third were found while
measuring the first and are on `main` today: a standalone SVG whose elements carry a namespace
prefix was read as clean with a script in it, and a file of the word `set` reached the scan
deadline.

## On the base revision

**Verified** with `scan_bytes` on the rules of `0d2bc8c` and of the branch. "Page" is
`<p>Chart</p><svg>…</svg>` named `p.html`. A verdict is default / agent-ingest / agent-document.
"Chromium" is what `DOMParser` gives the element (`text/html` for a page, `image/svg+xml` for a
document); nothing a document holds was run for this column.

| Tag in a page | `0d2bc8c` | Branch | Chromium |
| --- | --- | --- | --- |
| `<image href="x" onerror="void 0">` (control) | advisory / block / block | the same | handler |
| `<image/onerror="void 0">` | clean / clean / clean | advisory / block / block | handler |
| `<image href="a.png"onerror="void 0">` | clean | advisory / block / block | handler |
| `<set attributeName="x"/onbegin="void 0">` | clean | advisory / block / block | handler |
| `<image alt="a>b" onerror="void 0">` | clean | advisory / block / block | handler |
| `<image onerror='"use strict";f()'>` | clean | advisory / block / block | handler |
| `onerror` after a 2,000-byte quoted value | clean | advisory / block / block | handler |
| 5,000 spaces before the `=` of `onerror`, after it, or inside its quote | clean | advisory / block / block | handler |
| `<g onload`, 5,000 spaces, `=void(0)>` | clean | block / block / block (`doc_svg_active`) | handler |
| `<image`, 5,000 spaces, `onerror="void 0">` | clean | clean | handler |
| `onerror` after a 5,000-byte quoted value | clean | clean | handler |
| `<image a<b onerror="void 0">` | clean | clean | handler (the attribute is named `a<b`) |
| `<image alt="set onerror=f() here"/>` | advisory / block / block | clean | no handler |
| `<image onerror="" onerror="void 0">` | advisory / block / block | clean | `onerror=""`: the first attribute of a name is kept |
| `<image.x onerror="void 0">` | advisory / block / block | clean | the element is `image.x`, not an image |
| `<image alt="x onerror=f()>` (the quote never closes) | advisory / block / block | clean | no element |
| `<image onerror="&#32;">` | advisory / block / block | the same | a value of one space |
| `<image onerror`, 300 spaces, `="">` | clean | advisory / block / block | an empty value |
| `<text>onload`, 300 spaces, `done</text>` | clean | block / block / block | text |

The three rows that are clean on both are the handler rule's part of this record's
[open list](#what-stays-open). The last two rows are new holds without a handler: see
[what the strings over-read](#what-the-strings-over-read).

| Standalone file | `0d2bc8c` | Branch | Chromium, loaded from `file://` |
| --- | --- | --- | --- |
| `<svg xmlns="…"><script>` (control), `logo.svg` | block | block | the script runs |
| `<s:svg xmlns:s="http://www.w3.org/2000/svg"><s:script>…`, `logo.svg` | clean / clean / clean | block / block / block | runs |
| The same named `logo.xml` | clean | block | runs (`text/xml`) |
| `<s:svg xmlns:s="…" onload="…"/>` | clean | block | runs |
| `<s:image href="x" onerror="…"/>` in that root | clean | advisory / block / block | runs |
| `<s:set attributeName="x" to="1" onbegin="…"/>` in that root | clean | advisory / block / block | runs |
| `<s:a href="javascript:alert(1)">` in that root | clean | advisory / block / block (`doc_svg_active_link`) | the element has the address; not clicked |
| `<svg xmlns="…" xmlns:s="…"><s:script>…` (only the script is prefixed) | clean | block | runs |
| `<svg:svg xmlns:svg="…"><svg:script>…` | clean | block | runs |
| `<s:svg xmlns:s="http://example.invalid/ns"><s:script>…` | clean | block | does not run: the root is not an svg element |
| The prefixed document named `logo.html` | clean | block | does not run: an HTML parser makes unknown elements |
| `<svg:svg><svg:script>` inside an HTML page | clean | clean | does not run |
| `<s:svg><s:script>` inside an XHTML page (`p.xhtml`, root `html`) | clean | clean | **runs** |
| A prefixed document whose description names `s:script`, no script element | clean | clean | nothing to run |

"Runs" means an inert marker the scratch script wrote (`data-ran` on the root element) was set
400 ms after the file was opened. An XML parser reads an element by its namespace, not its
prefix, so `<s:script>` under a prefix bound to the SVG namespace is an SVG script. The rules on
`0d2bc8c` looked for `<svg` and `<script` and found neither.

## A file of the word `set`

Timing the first change found two costs that are on `main`. Each is a 4 MiB file through
`scan_bytes` with the rules of `0d2bc8c`; the figures were taken while other jobs ran, so they
are high, and the ratios are what to read. [Timing](#timing) has the same inputs measured again
after the change.

| 4 MiB of | `0d2bc8c` | Why |
| --- | --- | --- |
| `set ` after `<svg>` | 30 s, **incomplete** (`timeout`) | `doc_svg_active_link`'s animation string began with an optional prefix, `<([A-Za-z][\w.-]{0,32}:)?(set\|animate)\s…`, so YARA-X searched for the word and read up to 1,024 bytes after each |
| `x:set ` after `<svg>` | 26 s | the same string |
| `onerror=1 ` in a page | 16 to 17 s | `doc_svg_event_handler`'s strings ran from the element name to the handler; the engine searched for the handler's name and read each tag backward |
| `onbegin=1 ` in a page | 19 s | the same |

The cause is read from timing, which followed the count of the word and not the count of tags.
YARA-X's source was not read. `check_worst_case_timing.py` had no input like any of the four.

## The change

`rules/local/doc_svg_event_handler.yar` is now generated from
`rules/templates/doc_svg_event_handler.yar.tmpl` and the SVG start-tag fragments in
`rules/templates/fragments.toml`. `rules/local/doc_svg_active.yar` is edited by hand as before.

**The handler rule reads a tag in two strings.** A walk starts at the element name
(`(<image|<feImage|<svg|<use)` or the five animation names) and follows the HTML tokenizer's
attribute states: white space or `/`, then attributes, each a name, an optional `=`, and a
double-quoted, single-quoted, or unquoted value. It stops where an attribute named for the
handler begins. A name that only starts like the handler (`onerrorx`, `onerr`) is walked as an
ordinary attribute; the fragments spell out every way a name can differ from `onerror` and
`onbegin`. The handler is a second string, from its name on. The condition places it:
`$error at (@error_tag[i] + !error_tag[i])`. An element name is the only literal a walk holds, so
the engine searches for the tag.

- `$begin_far` and `$error_far` are the handler's name and 256 bytes of white space, `=`, and
  quotes. They stand in for a body the engine cannot reach: a match ends 4,096 bytes from its
  start.
- Under a namespace prefix the walk reads XML: white space between attributes, quoted values, no
  `<` in a value (`$begin_xtag`, `$error_xtag`). An XML parser refuses a tag written any other
  way.
- `doc_svg_active` gains `$onload_far`, `onload` and 256 bytes of white space, counted in an svg
  the way `$onload` is.

**An SVG document may carry a prefix.** `$xsvg` is an `svg` element under any prefix and `$xroot`
is one at the start of the file after the prolog. In a file named `.svg` or `.svgz`, or whose
root is an svg element with or without a prefix, `doc_svg_active` blocks a `script` element under
any prefix (`$xscript`) and an `onload`; the two advisory rules read their elements under a
prefix there too. Nothing is added for a page: in HTML a prefixed name is an unknown element, and
the in-page test still counts `<svg` tags.

**The animation string is two.** `$animate` is `(<set|<animate)` and the rest of the old
pattern. `$animate_x` is the prefixed name, searched by its colon and read as XML. Both are
flood-guarded at 1,024 matches like the rule's other strings.

Every positional condition keeps its fallback for a full match list (`#x >= 1000000`), now for
the walk strings and the handler strings. The fallback is outside the `$svg` test so that a
prefixed document reaches it.

## What the strings over-read

Held on the branch with no handler in the browser. Each is in
`probe_svg_handler_browser.py`'s known list or `check_rule_pairs.py`.

- `onload` and 256 bytes of white space in an svg's text, with no `=` (**block**, as every
  `onload` in an svg is). 255 bytes stay clean.
- A handler name on a covered element followed by 256 bytes of white space, `=`, and quotes, and
  then an empty value (advisory).
- A handler whose whole value is a character reference to white space (advisory, as on
  `0d2bc8c`).
- In an SVG document, `ONERROR` in capitals (advisory, as on `0d2bc8c`): an XML parser is
  case-sensitive, and the rule cannot tell which parser will read the file.
- In an SVG document, a `script` element under a prefix bound to another vocabulary, and a
  prefixed SVG document named `.html` (block). The rules read no namespace declarations.
- A covered start tag written inside another attribute's quoted value,
  `<image alt="<image onerror=f()>">` (advisory, as on `0d2bc8c`). The walk starts at every
  element name; it cannot know that one sits inside a value. The handler alone inside a value,
  with no tag before it, is what the change cleared.

Cleared on the branch, held on `0d2bc8c`: the four rows of the first table that Chromium gives
no handler. One of them depends on which attribute a reader keeps. Chromium keeps the first of
two `onerror` attributes, as the HTML standard says; a tool that re-serializes a page and keeps
the last would turn `onerror="" onerror="f()"` into a live handler. No such tool was run.

## After the change

| Check | Command | Result |
| --- | --- | --- |
| The inputs above | scratch probe over both rule trees, and `DOMParser` in Chromium for each page row | the tables above; 54 spellings, 3 policies each |
| Tag walk against the browser | `docs/research/probe_svg_handler_browser.py write OUT --length 6 --xml-length 6 --fuzz 400000`, `node docs/research/svg_handler_oracle.js OUT`, `… compare OUT` | `6096634 documents, 0 read differently, Chromium 158.0.8127.88`, exit 0. In a page: 2,347,953 `onerror` tags and 2,347,933 `onbegin` tags agree, 1,548 are cut by the end of the document, and 11 are known cases. Under a prefix: 698,557 and 698,582 agree, 2,047 are in a document the XML parser refuses for something outside the tag, and 3 are known cases. The oracle's self-check passed: no handler ran, and a malformed document was refused |
| The probe finds a planted error | `… compare OUT --fault slash` and `--fault inside` on a 121,585-tag plan | exit 1 for each: 19 `MISS` (the walk no longer reads `/`), 143 `WRONG` (the handler read inside a quoted value) |
| Prefixed documents in the browser | scratch script, 11 files opened from `file://` | the second table |
| Lint | `docs/verification/lint_rules.py` | `local rules compiled and linted (89); vendor overrides (2)` |
| Generator | `scripts/generate_rules.py --check`, `docs/verification/check_rule_generator.py` | `generated rule files are current (5)`; `rule generator checks passed (22)` |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (121 rules)`; 12 pairs added, each a spelling above beside its nearest clean text |
| Added rules | `docs/verification/check_added_rules.py` | `added-rule checks passed (272 plus 4 vendor-override cases)` |
| Detection gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0; 864 cases as expected and 34 `OPEN`, 11 of them from this record. The SVG handler family grew from 6 cases to 44; the two `OPEN` markers for the row's spellings were removed |
| Match cap | `docs/research/probe_match_cap.py` | `4211 flooded texts over 84 rules (…); 0 with a cap blind spot, 0 fail`; two floods added, a tag flood before a handler tag and `onload` runs before an in-svg `onload` |
| A real full list | scratch: 1,100,000 handler names, tags, or prefixed names before one handler tag | `tokens.html`, `tags.html`, `prefixed-tokens.svg`: advisory with `doc_svg_event_handler`, `match_rescan_limit` 4,000,000 |
| Coverage probe | `docs/research/probe_rule_coverage.py --verify` | `"passed": true`, exit 0 |
| Precision | `docs/verification/measure_precision.py --fail-over` | exit 0, unchanged: 1, 4, 4, 4 of 328 held under default, agent-ingest, agent-document, agent-strict, all four in the documented Windows shortcut files; no rule over 2% |
| Worst-case timing | `docs/verification/check_worst_case_timing.py` | `PASS: 119 adversarial inputs, each exactly 4 MiB`, exit 0. The six new inputs took 1.2 to 4.8 s; the slowest of the run is `pdf-encrypt-tokens.pdf` at 7.8 s |
| Every markup file on the machine | `docs/verification/sweep_rule_changes.py --base-ref HEAD` (`HEAD` was `0d2bc8c` when both sweeps ran) over a copy of the 6,844 distinct `.svg`, `.html`, `.htm`, `.xhtml`, and `.xml` files under 512 KiB (4,688 SVG, 312 HTML, 1,844 XML; one is empty) | `6843 files, 0 with changed findings, 170 hits before and 170 after` |
| Installed files | the same sweep over `/usr/share/doc`, `/usr/lib/python3.12`, `/usr/share/vim`, `/opt/node-tools/node_modules`, `/opt/google-cloud-sdk/platform`, `/opt/node24/lib`, `/usr/local/go`, `/opt/rbenv`, `--limit 60000` | `28806 files, 0 with changed findings, 82 hits before and 82 after`: every text file under those roots, below the limit. Twelve rules hit, the same files each time; `doc_svg_active` on 5 files before and after, the two advisory SVG rules on none |
| Conformance | `yara-gate conform` | `CONFORM PASS: 157 fixtures, 471 checks, 0 changed verdicts, 0 changed findings`; `scripts/build_conformance.py --check`: `current: conformance.json` |
| Selftest | `yara-gate selftest` | `SELFTEST PASS` |
| Focused tests | `pytest tests/test_conform.py tests/test_demo.py tests/test_pages_build.py tests/test_pages_deploy.py` | `54 passed` |
| Static | `ruff check`, `ruff format --check`, `mypy --strict src scripts`, `check_text_controls.py`, `check_doc_links.py` | all pass: 371 files formatted, `Success: no issues found in 38 source files`, `text control check passed (488 files)`, `doc link check passed (1352 relative links)` |

The markup sweep is a thin test of these strings. Its files hold no prefixed `svg` or `script`
element, no `set` or `animate` tag, 3 files with the word `onerror`, and 5 with `onload`. It
shows that nothing on this machine changed; it says little about files that use the spellings
this change reads.

### Timing

Each input is 4 MiB through `scan_bytes` under the default policy, with the rules of `0d2bc8c`
and of the branch, in one process per tree after a warm-up scan. A two-process sweep was running
on the four-core container throughout, so read the pairs, not the absolute figures.

| Input (`check_worst_case_timing.py`) | `0d2bc8c` | Branch |
| --- | --- | --- |
| `svg-handler-names.html`: `onerror=1 ` in a page | 15.77 s | 1.28 s |
| `svg-set-words.svg`: `set ` | 29.80 s, incomplete (`timeout`) | 1.20 s |
| `svg-prefixed-set-words.svg`: `x:set ` | 23.41 s | 1.82 s |
| `svg-bare-name-tags.svg`: `<use ` and 2,000 names without values | 1.71 s | **4.74 s** |
| `svg-handler-tags.svg`: `<use onerror=1 ` | 2.65 s | **4.21 s** |
| `svg-onload-runs.svg`: `onload`, 255 spaces, `x` | 1.07 s | 1.08 s |
| `svg-void-links.svg` | 2.54 s | 2.88 s |
| `svg-foreign-embeds.svg` | 2.83 s | 2.76 s |

Two inputs are slower. The walk reads a tag through more states than `[^<>]{0,1024}` did, and it
reads four times as far, so a file of long tags costs 1.6 to 2.8 times what it did. A tag of
names without values is the slowest shape found. Start tags nested inside quoted values, so
that two or three walks read the same bytes (`<use x="<use y='<use a a a …'">`), took 1.5 to
3.8 s against 0.8 to 1.8 s on `0d2bc8c`, less than the tag of bare names. Both slower inputs
are in the timing check, at about half its ceiling here.

### Hosted CI

On the first pushed head, `3f8bf72` (rules, fixtures, and recordings as here), every job passed.
`check (macos-15)`: `PASS: 119 adversarial inputs, each exactly 4 MiB`, with
`svg-bare-name-tags.svg` at 4.85 s, `svg-handler-tags.svg` at 4.49 s, the three fixed floods at
1.1 to 1.8 s, and the slowest input of the run at 7.04 s (`mail-quoted-parameter.eml`);
`SELFTEST PASS`; pytest `1841 passed, 1 skipped`. `scan-only (windows-latest)`, the demo
re-record against the committed baseline, and CodeQL passed.

## Demo

The 152 earlier Pages scenarios record the same outcomes (9,490 recorded fields, 0 changed),
finding offsets and lengths included.

Two pairs are added, both clean on `0d2bc8c` under every policy:

- `svg_slash_handler` is the vendor portal page with `<image href="logo.png"/onerror="void 0"/>`
  in its inline logo: advisory / block / block, `doc_svg_event_handler` in `raw` and
  `text-folded`. Its twin, `svg_slash_handler_benign`, has `/onerror=1/` inside the quoted
  address and is clean under every policy.
- `svg_prefixed_script` is `logo.svg` with every element under `s:`, bound to the SVG namespace,
  and a script: block / block / block, `doc_svg_active` at offset 0, length 6. Its twin,
  `svg_prefixed_script_benign`, has a description that names `s:script` where the script was
  and is clean under every policy.

`web-demo/recordings.json` was recorded at `6185057` with `scripts/record_pages_demo.py`, and a
second recording against it as `--baseline` reported `Outcomes match the reviewed baseline`.
`scripts/build_pages.py` built `four public files …; 156 scenarios / 468 policy recordings
validated`.

**Browser.** In Chromium 158 at 1,280 and 390 px, the built replay shows 76 / 76 attacks held
under `agent-ingest`, 76 / 76 twins clean, 0 findings across 228 twin recordings, and 4 / 4
unfinished scans. The two new pairs read block / block / advisory against clean and block /
block / block against clean under `agent-ingest`, `agent-document`, and `default`. No console
error, no horizontal scroll, no request off the page's origin.

The live demo (`yara-gate demo --port 0 --rules <a copy of the bundled rules>`, loopback) scans
the same pairs with the real scanner and shows the same verdicts. "Run every pair" gives 155 of
155 as expected under each policy: 76 / 76 attacks with a finding, 10, 76, and 48 of 76 held
under `default`, `agent-ingest`, and `agent-document`, 76 / 76 twins clean, 0 findings on twins,
3 / 3 unreadable inputs incomplete.

The public page itself changes when this merges: the deploy workflow re-records on the merged
commit and checks it against the committed baseline.

## What stays open

Each detection gap below is verified clean on `0d2bc8c` and on the branch under every policy and
has an `OPEN` case in `probe_detection_gaps.py`. The timing item has no check. All have a row in
the [backlog](../research/detection-backlog.md).

- **A handler more than about 4,000 bytes into its tag.** `<image`, 5,000 spaces, `onerror=…`,
  or a 5,000-byte address before the handler, in a page or a standalone SVG. YARA-X ends a match
  4,096 bytes from its start, so the walk cannot reach it. On `0d2bc8c` the reach was 1,024
  bytes. An attacker who knows the limit pads past it; this change raises the cost of that from
  1 KiB to 4 KiB and does not remove it.
- **A `<` inside an attribute name or an unquoted value before the handler**
  (`<image a<b onerror=…>`). The tokenizer takes the `<` as a character. The walk stops at it,
  because a walk that crossed `<` would run from every start tag of a file to the limit.
- **The same tag spellings in `doc_svg_active_link`.** `<a/href="javascript:…">`, an `href`
  straight after a closing quote, after a quoted value that holds `>`, after a value past 1,024
  bytes, with 5,000 spaces before its `=`, and `<set attributeName="href"/to="javascript:…">`.
  Chromium gives each element the `javascript:` address. The link strings were not moved to a
  walk: they find the first and last target of a tag and read the no-op target at a fixed
  distance from the match's end, which a walk changes. Six `OPEN` cases.
- **The link rule is over the timing ceiling on a file of `href=javascript: ` with no tag.**
  4 MiB of it after `<svg>` took 15.5 to 17.8 s through `scan_bytes` on `0d2bc8c` and 15.7 to
  17.2 s on the branch, clean both times; `x:href="javascript:f()" ` took 10.7 to 12.3 s on
  both. That is over the 10 s ceiling of `check_worst_case_timing.py` and under the 30 s scan
  deadline, and the check has no input like it: one cannot be added while it would fail. The
  link strings hold `href` as a literal, so the engine searches for it and reads up to 1,024
  bytes backward from each, the cost this change removed from the handler rule. Writing the
  element name as `<a` with no optional prefix, the split that fixed the animation string, does
  not help: that string alone still took 6.4 s on the flood against 6.8 s, and nothing on a
  flood of `<a x `, so the engine still searches for `href` (read from timing). The fix is the
  walk in the bullet above.
- **A prefixed svg inside an XHTML page.** Chromium runs `<s:svg><s:script>` in a document whose
  root is `html` when the file is read as XHTML. In a page the svg has to be found before what it
  holds counts, and the scope proof reads tags as the HTML tokenizer does. One `OPEN` case.

## What this does not show

- One Chromium build is one parser. Firefox and WebKit were not run. The attribute states are
  the HTML standard's and XML's, which every engine implements; only Chromium was observed.
- The browser comparison covers `doc_svg_event_handler`'s walk. `doc_svg_active`'s new strings
  and the link rule's `$animate_x` were checked with directed cases, not a generated set.
- The timings were taken on a shared container and vary by a factor of two between runs. The
  timing check's 10 s ceiling is the contract; the table is a comparison.
- The sweeps are regression checks on files already on this machine, not a false-positive rate,
  and the precision corpus is synthetic.
- The broad pytest suite and the Windows job were not run locally. Hosted CI ran them on
  `3f8bf72` ([above](#hosted-ci)); four test files whose expectations come from the catalog, the
  manifest, and the recordings were also run here.
