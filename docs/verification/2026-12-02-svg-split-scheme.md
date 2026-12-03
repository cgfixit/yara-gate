# `doc_svg_active_link`: a `javascript:` scheme split by a tab or a line break (2026-12-02)

Source: `main` at `056cc82`, branch `claude/practical-carson-icjdm5`. Linux x86_64, Python
3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. Browser: Chromium 158.0.8127.36
(Playwright's bundled build), headless. No rule id, severity, or policy changes. The lead is the
backlog row "A `javascript:` scheme split by a tab, line feed, or carriage return".

## On the base revision

**Verified** with `scan_bytes` on `056cc82` and the shipped rules. Each input is one SVG whose
`<a href="...">` wraps a text label; "in a page" puts the same SVG inside `<html><body>`.

| `href` (or `set to=`) | `.svg` default / agent-ingest / agent-document | in a page | Chromium, `.svg` | Chromium, in a page |
| --- | --- | --- | --- | --- |
| `javascript:alert(1)` (control) | advisory / block / block | advisory | runs | runs |
| `java&#9;script:alert(1)` | clean / clean / clean | clean | runs | runs |
| `java&#10;script:alert(1)` | clean | clean | runs | runs |
| `java&#x0D;script:alert(1)` | clean | clean | runs | runs |
| `j&#9;a&#9;v...t&#9;:alert(1)` (a tab after every letter) | clean | clean | runs | runs |
| `java&Tab;script:alert(1)`, `javascript&NewLine;:alert(1)` | clean | clean | no (XML has no such entity) | runs |
| a raw tab or line feed byte inside `javascript` | clean | clean | no (XML turns it into a space) | runs |
| `<set attributeName="href" to="java&#9;script:alert(1)"/>` | clean | clean | runs | runs |
| `java&#32;script:alert(1)` (near-miss) | clean | clean | no | no |
| `https://example.com/java&#9;script` (near-miss) | clean | clean | no | no |
| `java&#9;script:` as text, not in a link (near-miss) | clean | clean | no | no |

"Runs" means a dialog opened when the link was clicked (`docs/research` has no probe for this;
the scratch script loaded each file from `file://`, clicked the first `a`, and listened for a
dialog). The WHATWG URL parser deletes every ASCII tab and newline from its input before it
reads the scheme, which is the behaviour observed. A space is not deleted.

`$link_first`, `$link_last`, and `$animate` each ended in the literal `javascript:`, so a
character between its letters left no match in the raw bytes, in `html-unescaped` (where
`&#9;` becomes a tab), or in `text-folded`.

## The change

`rules/local/doc_svg_event_handler.yar` (not a generated file): the three strings spell the
scheme `j[\t\n\r]*a[\t\n\r]*v ... t[\t\n\r]*:` (lazy `*?` in `$link_first`, which is the lazy
string). The raw bytes carry a raw tab; the `html-unescaped` view carries a decoded `&#9;`,
`&Tab;`, or `&NewLine;`. No string is added or removed, and an unsplit scheme matches at the
same offset with the same length as before.

The no-op exemption reads `$void` at the match's last 11 bytes. A split scheme is longer, so it
counts whatever its target: `java&#9;script:void(0)` is now held. No producer examined splits a
scheme, and finding the token's start would need a second offset search per link. A raw tab in a
standalone `.svg`, which an XML parser turns into a space so nothing runs, is held for the same
reason; both are recorded under "What this does not show".

## After the change

| Check | Command | Result |
| --- | --- | --- |
| The inputs above | scratch probe | every split spelling, in `.svg` and in a page, is advisory / block / block; the three near-misses stay clean |
| Lint | `docs/verification/lint_rules.py` | `local rules compiled and linted (89)` |
| Rule pairs | `docs/verification/check_rule_pairs.py` | `rule pairs passed (121 rules)`; two pairs added: `java&#9;script:` against `java&#32;script:` in a link, and `java&#10;script:` in `set to=` against the same text outside a link |
| Detection gaps | `docs/research/probe_detection_gaps.py --verify` | exit 0; three cases added (tab reference in `.svg`, line feed in a page, the space near-miss) |
| Match cap | `docs/research/probe_match_cap.py` | `3679 flooded texts over 84 rules ...; 0 with a cap blind spot, 0 fail` |
| Rule timing, 4 MiB floods | the rule file alone, base against branch | `<svg><a href="` 0.10 → 0.19 s; `...j\t` 0.14 → 0.25 s; the scheme split by tabs 0.05 → 0.19 s; `<set to="j` 0.09 → 0.19 s; `<animate values="` plus 200 `j` 0.02 → 0.22 s; `javascript:` links 0.33 → 0.35 s, `void(0)` links 0.38 → 0.42 s |
| Worst-case timing | `docs/verification/check_worst_case_timing.py` | `PASS: 109 adversarial inputs, each exactly 4 MiB` |
| Coverage probe | `docs/research/probe_rule_coverage.py --verify` | `"passed": true` |
| Precision | `docs/verification/measure_precision.py --fail-over` | unchanged: 1, 4, 4, 4 of 328 held under default, agent-ingest, agent-document, agent-strict |
| Every SVG and HTML file on the machine | `docs/verification/sweep_rule_changes.py --base-ref 056cc82` over a copy of the 5,003 distinct `.svg`, `.html`, `.htm`, and `.xhtml` files under 512 KiB (4,689 SVG) | `5003 files, 0 with changed findings, 3 hits before and 3 after` |
| Installed files | the same sweep over `/usr/share/doc`, `/usr/lib/python3.12`, `/usr/share/vim`, `/opt/node-tools/node_modules`, `/opt/node24/lib` | `8330 files, 0 with changed findings, 44 hits before and 44 after` |
| Conformance | `yara-gate conform` | `CONFORM PASS: 147 fixtures, 441 checks, 0 changed verdicts, 0 changed findings` |

## Demo

The 144 earlier Pages scenarios record the same outcomes (8,869 recorded fields, 0 changed). In Chromium, the built replay shows the pair as block / block / advisory against clean, with no console errors and no horizontal scroll at 390 px; the live demo (`yara-gate demo` on loopback, disposable rules) shows it advisory / block / block, and "Run every pair" gives 145 of 145 as expected under each policy with 0 findings on twins.


One pair added: `svg_split_scheme_link`, the script button with `java&#9;script:` (clean on
`056cc82`, advisory / block / block now, found in `html-unescaped` and `text-folded`), and
`svg_split_scheme_benign`, the same button split by `&#32;`, which Chromium keeps as a relative
link, clean under every policy.

## Also checked

- **A PDF font object defined twice** (backlog row verified clean on `2b6eda8`, November 10).
  On `056cc82`, a page whose `/F1 5 0 R` names an object written twice, one definition mapping
  the codes to an override and the other to `x`, is advisory / block under `default` /
  `agent-ingest` in either order; the decoy alone is clean. The row is marked built. The commit
  that closed it was not bisected; the November 12 change that reads every definition (B7) is
  the likely one.
- **The `iex ` and `http://` flood timing row**, re-measured on `056cc82` on this machine:
  4 MiB of `iex ` is incomplete (`match cap reached`) in 13.9 s, `iex(` in 21.2 s, and
  `http://` is clean in 17.1 s. On 1 MiB of `http://` four strings cost 3.4 s together:
  `agent_markdown_exfil` `$reference` 1.0 s, `agent_secret_transfer_request` `$request` 0.9 s,
  `win_lolbin_download` `$bitsadmin` 0.8 s, `script_mshta_remote` `$remote` 0.65 s. Without
  `nocase` each costs under 0.01 s, so YARA-X searches for `://` instead of the command word;
  `$remote` without its `{4,256}` tail costs 0.02 s. Every rewrite found changes a match's
  length or what it accepts, so nothing was changed and the row stays open.

## What this does not show

- Firefox and Safari were not run. The deletion is in the WHATWG URL standard every engine
  implements; only Chromium was observed.
- `java&#9;script:void(0)` and a raw tab inside the scheme of a standalone `.svg` are held,
  though neither runs anything. Both are spellings no producer examined writes.
- Other URL-reading rules (`doc_svg_event_handler`'s handlers, HTML outside SVG) were not
  changed; a page link with a split scheme outside an `svg` element is outside this rule's
  scope, as the unsplit one is.
- The sweeps are regression checks on files already on this machine, not a false-positive
  rate.
