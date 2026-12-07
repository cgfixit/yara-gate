# SVG link tags read as a parser reads them

Date: 2026-12-08. Base: `main` at `ac22c93`. YARA-X 1.24.0, 89 bundled rules, Linux, no vendor
packs. This record is being written with the change: the sections marked pending have no
result yet and claim none.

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

The last three rows are cleared on the reading that a browser follows the first unprefixed
`href`. That reading is what the browser comparison below tests; until it reports, the three
rows are a design claim, not an observation.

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

## Checks

| Check | Result |
| --- | --- |
| `docs/verification/lint_rules.py` | `local rules compiled and linted (89); vendor overrides (2)` |
| `docs/verification/check_rule_pairs.py`, six pairs added | `rule pairs passed (121 rules)` |
| `docs/research/probe_detection_gaps.py --verify` | exit 0; the six `OPEN` link cases are caught and removed from `OPEN`, three benign boundaries added |
| `docs/research/probe_match_cap.py`, two floods added | `4427 flooded texts over 84 rules …; 0 with a cap blind spot, 0 fail` |
| Browser comparison (`probe_svg_handler_browser.py`, link and animation families added) | Pending |
| `sweep_rule_changes.py` over installed files and over the machine's markup files | Pending |
| `check_worst_case_timing.py`, four inputs added | Pending |

### Timing so far

One run each through `scan_bytes` on 4 MiB, on a container that was running other work, so
the figures are loose:

| Input | `ac22c93` | Change |
| --- | --- | --- |
| `href=javascript: ` repeated, no tag | 15.3 s | 2.7 s |
| `x:href=javascript:y ` repeated, no tag | 12.7 s | 2.8 s |
| one `<a ` and then `x:href="javascript:f()" ` repeated | 27.6 s | 4.5 s |
| `<a ` repeated | 4.6 s | 6.6 s |
| `<a ` and 2,000 valueless names, repeated | 1.9 s | 3.7 s |

The last two are slower, under the timing check's 10 s ceiling.

## What this does not show

Pending results are listed above. Only Chromium is compared, when it is. The sweeps are
regression checks on files already on this machine, not a false-positive rate.
