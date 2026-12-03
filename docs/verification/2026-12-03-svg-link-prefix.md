# `doc_svg_active_link`: `href` under a namespace prefix other than `xlink:`, and a file of `void(0)` links (2026-12-03)

Source: `main` at `71c90ae`, branch `claude/practical-carson-icjdm5`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Browser: Chromium 158.0.8127.36
(Playwright's bundled build), headless. No rule id, severity, or policy changes. The lead is the
backlog row "An SVG `href` in a namespace prefix other than `xlink:`".

## On the base revision

**Verified** with `scan_bytes` on `71c90ae` and the shipped rules. Each input is one SVG whose
`<a>` wraps a text label; "in a page" puts the same SVG inside `<html><body>`.

| Link | `.svg` default / agent-ingest / agent-document | in a page | Chromium, `.svg` | Chromium, in a page |
| --- | --- | --- | --- | --- |
| `xlink:href="javascript:alert(1)"` (control) | advisory / block / block | advisory | runs | runs |
| `x:href="javascript:alert(1)"`, `xmlns:x` bound to XLink (beside `xmlns:xlink`, and alone) | clean / clean / clean | clean | runs | no |
| `x:href="javascript:alert(1)"`, `xmlns:x="urn:other"` | clean | clean | no | no |
| `href="&#1;javascript:..."`, `&#x1F;`, `&#12;` before the scheme | advisory / block / block | advisory | no | runs |

"Runs" means a dialog opened when the link was clicked (the scratch script from the
[split-scheme record](2026-12-02-svg-split-scheme.md), loading each file from `file://`). An XML
parser reads an attribute by its namespace, not its prefix, so in a standalone SVG `x:href` is
the XLink `href`. The HTML parser maps only the literal `xlink:href` into the XLink namespace, so
inside a page `x:href` is an ordinary attribute and nothing runs. The leading control characters
were already held: `text-folded` drops them. That lead was dropped.

**A generator writes the prefix.** Three SVG files on this machine bind XLink to `x`: the Firefox
logos Playwright bundles (`playwright-core/lib/vite/dashboard/assets/firefox-*.svg`), each with
`<use x:href="#c">` fragment links. The backlog row asked for a sample from a real generator
before the rule read another prefix.

## A file of `void(0)` links

Timing the change found a cost that is already on `main`. A 4 MiB `.svg` of
`<svg><a href="javascript:void(0)">`, with no partial link at the end, took 11.9 s through
`scan_bytes`, and 13.7 s named `.html`. That is over the 10 s ceiling of
`check_worst_case_timing.py`, which had no input like it. The `xlink:href` spelling took 9.8 s
and 8.6 s.

The rule file alone took 9.6 to 11.7 s. Its last branch, the in-page test, read
`#svg in (0..@[i]) > #svg_end in (0..@[i]) + #svg_self in (0..@[i] - 1)` for every link before it
read `not $void at (...)`. When every link is a no-op, the scope branch fails and this branch
counts the tags before each of 123,000 links. The strings on their own cost 0.1 to 0.2 s.

## The change

`rules/local/doc_svg_event_handler.yar` (not a generated file):

- `$link_first` and `$link_last` take `([A-Za-z][\w.-]{0,32}?:)??href` (greedy in `$link_last`)
  where they took `(xlink:)??href`. That is the same prefix the element name already accepts. An
  unprefixed or `xlink:` link matches at the same offset with the same length as before.
- The in-page branch tests `not $void at (...)` first and counts tags only for a link that is
  not a no-op. `and` has no side effects in YARA-X, so the swap changes no result.
- `check_worst_case_timing.py` gains `svg-void-links.svg`, the flood above.

## After the change

| Check | Command | Result |
| --- | --- | --- |
| The inputs above | scratch probe | `x:href` under either binding: advisory / block / block, and advisory in a page; the control unchanged |
| Near-misses | scratch probe | clean under every policy: `x:href` to an https page, `x:href` to `javascript:void(0)`, `data-href` and `x:hreflang` holding `javascript:`, the attribute written as text, and `v-bind:href="javascript:void(0)"` in a page |
| Lint | `docs/verification/lint_rules.py` | `local rules compiled and linted (89)` |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (121 rules)`; one pair added: `x:href` to `javascript:` against `x:href` to an https page |
| Detection gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0; three cases added (`l:href` bound to XLink; the same to https; `data-href`) |
| Match cap | `docs/research/probe_match_cap.py` | `3703 flooded texts over 84 rules ...; 0 with a cap blind spot, 0 fail` |
| Rule file timing, 4 MiB | the rule file alone, base against branch | `void(0)` links: `href` 11.67 → 0.52 s (`.svg`), 9.52 → 0.36 s (`.html`); `xlink:href` 6.41 → 0.37 s; `x:href` 0.27 → 0.33 s. Prefix floods (`<svg><a x:href="`, ` a:b:c:href`, a 30-letter prefix) 0.00 to 0.32 s on both |
| Scan timing, 4 MiB | `scan_bytes`, base against branch | `void(0)` links: 11.94 → 4.64 s (`.svg`), 13.73 → 2.24 s (`.html`); `xlink:href` 9.81 → 2.29 s and 8.58 → 2.52 s; `x:href` 2.02 → 2.08 s |
| Worst-case timing | `docs/verification/check_worst_case_timing.py` | `PASS: 110 adversarial inputs, each exactly 4 MiB`; `svg-void-links.svg` clean in 2.21 s |
| Coverage probe | `docs/research/probe_rule_coverage.py --verify` | `"passed": true` |
| Precision | `docs/verification/measure_precision.py --fail-over` | unchanged: 1, 4, 4, 4 of 328 held under default, agent-ingest, agent-document, agent-strict |
| Every SVG and HTML file on the machine | `docs/verification/sweep_rule_changes.py --base-ref 71c90ae` over the copy of the 5,003 distinct `.svg`, `.html`, `.htm`, and `.xhtml` files under 512 KiB from the [split-scheme record](2026-12-02-svg-split-scheme.md) (26 `x:href` attributes in 3 files, all fragment links) | `5003 files, 0 with changed findings, 3 hits before and 3 after` |
| Installed files | the same sweep over `/usr/share/doc`, `/usr/lib/python3.12`, `/usr/share/vim`, `/opt/node-tools/node_modules`, `/opt/node24/lib` | `8330 files, 0 with changed findings, 44 hits before and 44 after` |
| Conformance | `yara-gate conform` | `CONFORM PASS: 149 fixtures, 447 checks, 0 changed verdicts, 0 changed findings` |

## Demo

The 146 earlier Pages scenarios record the same outcomes (9,010 recorded fields, 0 changed).

One pair is added. `svg_prefixed_link` is the script button with its target in `l:href` and `l`
bound to XLink. It is clean on `71c90ae`; it is now advisory / block / block, found in `raw` and
`text-folded`. Its twin, `svg_prefixed_link_benign`, is the same `l:href` pointing at an https
page and is clean under every policy.

In Chromium, the built replay shows the pair as block / block / advisory against clean, with
no console errors and no horizontal scroll at 390 px. The live demo (`yara-gate demo` on loopback, disposable rules) shows it as advisory / block / block against clean. "Run every pair" gives 147 of 147 as expected under each policy, with 0 findings on twins.

## What this does not show

- Firefox and Safari were not run. Namespace-aware attribute lookup is XML's rule, which every
  engine implements; only Chromium was observed.
- The rule reads no namespace declarations. A prefix bound to another namespace, and a prefixed
  `href` in an HTML page, are held though neither runs. No file examined writes `javascript:`
  under a prefixed `href`.
- `doc_svg_event_handler`'s own in-page test counts tags for each handler in the same way. It is
  reached only when 1,024 or fewer `svg` tags and handlers stand in the file, so its counts stay
  small, and it was not changed.
- The sweeps are regression checks on files already on this machine, not a false-positive
  rate.
