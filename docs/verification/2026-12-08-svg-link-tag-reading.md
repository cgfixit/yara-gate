# SVG link tags read as a parser reads them

Date: 2026-12-08. Base: `main` at `ac22c93`. YARA-X 1.24.0, 89 bundled rules, Linux, no vendor
packs. Chromium 158.0.8127.88 through Playwright. The rule is as of `1b6d516`; later commits
change the probe's oracle and the documents.

## On the base revision

The [handler record](2026-12-07-svg-tag-reading.md#what-stays-open) left
`doc_svg_active_link` reading a tag the old way: its link strings asked for white space before
`href` and read 1,024 bytes of the tag. Scanned through `scan_bytes` in a page's `<svg>`, with
the default policy, on `ac22c93` and on this change:

| Tag | `ac22c93` | Change |
| --- | --- | --- |
| `href` after a space (control) | advisory | advisory |
| `href` straight after a slash that follows the element name | clean | advisory |
| `href` straight after the closing quote of another value | clean | advisory |
| `href` after a quoted value that holds `>` | clean | advisory |
| `href` after a 2,000-byte value | clean | advisory |
| 5,000 spaces before or after the `=` of `href` | clean | advisory |
| `xlink:href` after a slash, after a quoted `>`, or 5,000 spaces from its `=` | clean | advisory |
| a `set` whose `to` follows a slash, a closing quote, or a quoted `>` | clean | advisory |
| an unprefixed `javascript:` href inside another attribute's quoted value | advisory | clean |
| a second `href` after a first that is a fragment link | advisory | clean |
| `xlink:href="javascript:…"` after an unprefixed `href="#"` | advisory | clean |

The last three rows are cleared because the browser follows the first unprefixed `href`, and
`xlink:href` only when there is none. The browser comparison below asks Chromium for the link's
resolved target, `href.baseVal` on the element, and finds no tag where the rule reads it
otherwise.

## The change

- `$link_tag` and `$link_xtag` walk a link's start tag from the element name to its first
  unprefixed `href`, or to where the attributes end, with the fragments the handler rule uses
  (`attributes_before_href` in `rules/templates/fragments.toml`).
- `$href` is an href whose value is a `javascript:` URL, and the condition places it where a
  walk ends. `$href_noop` at the same place is the legacy no-op target, and `$href_far` is an
  href with 256 bytes of white space, `=`, and quotes after its name.
- `$xhref` is the same under a prefix. A tag may hold several, and a standalone SVG may bind
  XLink to any of them, so it is not placed at a name: it counts when it starts in the bytes
  the last link tag before it read. One inside a quoted value still counts, as on `ac22c93`.
- `$animate` holds its walk (`attributes_any`), because a tag may hold `from`, `to`, and
  `values` and any may be the one. The walk also reads `x = "v"` as three names, so a name
  inside such a value counts.
- The animation value is read to its own closing quote, or to white space when it has none.
  The first browser run found 31 generated `set` tags whose value held `>` or the other quote
  and which the earlier `[^"'<>]{0,256}` did not read; `ac22c93` misses them too.

## Checks

| Check | Result |
| --- | --- |
| `docs/verification/lint_rules.py` | `local rules compiled and linted (89); vendor overrides (2)` |
| `docs/verification/check_rule_pairs.py`, six pairs added | `rule pairs passed (121 rules)` |
| `docs/research/probe_detection_gaps.py --verify` | exit 0; the six `OPEN` link cases are caught and removed from `OPEN`, three benign boundaries added |
| `docs/research/probe_match_cap.py`, two floods added | `4427 flooded texts over 84 rules …; 0 with a cap blind spot, 0 fail` |
| Browser comparison (`probe_svg_handler_browser.py`, link and animation families added) | see below |
| `docs/verification/check_rule_generator.py` | `rule generator checks passed (22)` |
| `docs/verification/check_added_rules.py` | `added-rule checks passed (272 plus 4 vendor-override cases)` |
| `docs/verification/measure_precision.py --fail-over` | 328 files; 1 / 4 / 4 / 4 held under default / agent-ingest / agent-document / agent-strict, as on `ac22c93` |
| `yara-gate conform` | `CONFORM PASS: 157 fixtures, 471 checks, 0 changed verdicts, 0 changed findings` |
| `yara-gate selftest` | `SELFTEST PASS` |
| `docs/research/probe_rule_coverage.py --verify` | exit 0, `"passed": true` |
| `scripts/record_pages_demo.py --baseline web-demo/recordings.json` | `Outcomes match the reviewed baseline …; only provenance refreshed`, 156 scenarios |
| `sweep_rule_changes.py --base-ref origin/main` over the 6,843 markup files of the [handler record](2026-12-07-svg-tag-reading.md) | `6843 files, 0 with changed findings, 170 hits before and 170 after` |
| The same sweep over the installed roots of that record, `--limit 60000` | `28806 files, 0 with changed findings, 82 hits before and 82 after` |
| `check_worst_case_timing.py`, four inputs added | see Timing |

### Browser comparison

`write OUT --length 5 --xml-length 5 --fuzz 300000`, the oracle, then `compare`, on the rule
at `1b6d516`:

| Family | Result |
| --- | --- |
| html-link | 410,794 agree, 16 cut, 10 known, 301 prefixed |
| xml-link | 410,603 agree, 1 known, 508 malformed |
| xml-prefixed-link | 410,926 agree, 185 malformed |
| html-animate | 411,083 agree, 23 cut, 1 known, 5 lenient |
| The four handler families of the handler record | agree as there |

`3273680 documents, 0 read differently, Chromium 158.0.8127.88`. On the rule before the
animation value change the same plan gave 31 `MISS`, all html-animate. `--fault link-slash`
(the slash after `<a` removed) gives 48 read differently and exit 1; `--fault link-inside` (an
unprefixed href anywhere in the walked bytes) gives 28 and exit 1.

`prefixed` is an href under a prefix that the rule counts and the browser does not follow:
bound to the other namespace, inside a quoted value, or beside an unprefixed href. `lenient` is
a name the animation walk reads inside a value written with white space before its `=`. Both
are over-reads `ac22c93` has too, and pass.

After `2de6842` moved the scheme the oracle compares into the plan, a run of 32,568 documents
(`--length 3 --fuzz 3000`) gives 0 read differently. The full plan, run again on the probe as of `2de6842`, gives the same
counts in every family: `3273680 documents, 0 read differently, Chromium 158.0.8127.88`.

### Timing

`check_worst_case_timing.py` on this container (local) and on hosted macOS 15 for `2de6842`
(hosted), seconds on 4 MiB:

| Input | Local | Hosted |
| --- | --- | --- |
| `svg-href-words.svg` (`href=javascript: `, no tag) | 2.71 | 3.52 |
| `svg-prefixed-href-words.svg` | 2.58 | 3.53 |
| `svg-prefixed-href-tag.svg` (one `<a `, then prefixed hrefs) | 4.51 | 5.51 |
| `svg-link-name-tags.svg` (`<a ` and 2,000 valueless names) | 3.58 | 4.08 |
| `svg-void-links.svg` | 2.46 | 2.52 |
| `svg-bare-name-tags.svg` | 4.68 | 5.41 |
| `svg-handler-tags.svg` | 4.12 | 5.60 |

Local: `PASS: 123 adversarial inputs, each exactly 4 MiB`, the slowest input 7.74 s
(`pdf-encrypt-tokens.pdf`). Hosted: `PASS: 123 adversarial inputs, each exactly 4 MiB`, `SELFTEST PASS`, pytest
`1841 passed, 1 skipped`; the Windows scan-only job and the demo re-record passed, and CodeQL
reported no new alerts. On #403's run the two handler inputs took 4.85 s and 4.49 s; here they
took 5.41 s and 5.60 s. One run each, so this is either runner noise or the cost of the strings
added beside them; it was not separated.

On `ac22c93`, one run each through `scan_bytes` while other work ran on the container:

| Input | `ac22c93` | Change |
| --- | --- | --- |
| `href=javascript: ` repeated, no tag | 15.3 s | 2.7 s |
| `x:href=javascript:y ` repeated, no tag | 12.7 s | 2.8 s |
| one `<a ` and then `x:href="javascript:f()" ` repeated | 27.6 s | 4.5 s |
| `<a ` repeated | 4.6 s | 6.6 s |
| `<a ` and 2,000 valueless names, repeated | 1.9 s | 3.7 s |

The first three are why the timing check gains these inputs now: on `ac22c93` they would fail
it. The last two are slower, under the 10 s ceiling.

## What stays open

- An href more than about 4,000 bytes into its tag, or after a `<` in a name or an unquoted
  value: Chromium gives the link its target and the rule is silent, on `ac22c93` and here
  (`_known_links` in the probe).
- An href under a prefix that is not ASCII, and an animation under a prefix whose quoted value
  holds `>`: clean on both trees. The browser was not asked about these two.
- An href under a prefix is still over-read, as above.
- Whether a `data:` link target should count is a detection question this change does not
  take up.

## What this does not show

Only Chromium is compared; Firefox and WebKit were not run. The generated tags are short
strings over small alphabets and random longer ones, not real files. The sweeps are regression
checks on files already on this machine, which hold almost none of these spellings, not a
false-positive rate. Timings come from one run each on shared machines.
