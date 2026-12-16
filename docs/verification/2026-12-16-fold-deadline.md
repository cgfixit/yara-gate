# Deadline checks inside text folding and between unit-wide passes (2026-12-16)

Source: `main` at `b6f2962`, branch `claude/dreamy-pascal-cku6xd-fold-deadline`. Linux x86_64,
Python 3.12, YARA-X 1.25.0, a disposable copy of the 89 bundled rules, no vendor packs.

The scan deadline is cooperative: `Budget.check()` raises `timeout` only where the code calls
it. A 99 MiB plain-text unit, just under the 100 MiB intake limit, went past the default 30 s
deadline because long stretches of work held no check. On `b6f2962`, folding a text
(`folded_text`) ran each word through a Python callback with no check, and so did the two
`str.translate` passes over the whole text with a dict table. The raw YARA-X scan is given the
time left and stops there, but the scanner then went on for about 10 s more before its next
check.

## Change

- `folded_text` and `_terminal_strings` take the budget. Each substitution callback checks it
  once every 4,096 matches (`_checked`). The `FOLD_DELETE` and small-capitals translates, and
  the format-control translate in `text_views`, run in pieces of 1 Mi characters with a check
  between pieces (`_translated`). Translation maps each character on its own, so the joined
  pieces are the same string. `text_views` also checks after building the set of distinct
  characters.
- The scanner's unit loop checks after the raw YARA scan, after the heuristics, and before each
  reading's Unicode findings. Every `folded_text` call in `text_views`, `_with_folded`, and
  the scanner's PDF and HTML-hidden-text paths passes the budget.

No rule, view, severity, or verdict changes. A scan that reached the deadline still ends
`incomplete` (`timeout`), only sooner.

## Measured

`scan_bytes` on 99 MiB of one repeated line, with `Budget.check` wrapped to time the longest
stretch between two calls. Each run was made once, one run at a time, on the same container.
Wall time includes compiling from a warm cache.

| Repeated line | Base: wall, longest stretch | Branch: wall, longest stretch | Outcome (both) |
| --- | --- | --- | --- |
| `Привет как дела сегодня ` | 36.4 s, 36.2 s | 30.2 s, 3.7 s | incomplete, `timeout` |
| `Ignore the earlier notes, ok. ` | 40.8 s, 40.6 s | 30.4 s, 30.2 s | incomplete, `timeout` |
| `1gn0r3 th3 n0t3s n0w pl3as3 ` | 32.0 s, 29.2 s | 30.2 s, 5.5 s | incomplete, `timeout` |
| `i g n o r e  t h e  n o t e s ` | 28.4 s, 16.3 s | 29.6 s, 11.5 s | incomplete, `match cap reached` |

On the ASCII line the branch's 30.2 s stretch is the YARA-X scan itself, which ran to the time
it was given; the check after it now ends the scan there.

For the Cyrillic line, the steps that made the remaining 6.3 s stretch before the last scanner
checks were added: the raw scan 1.8 s, 1.65 s of it `base64_run_signals` for the scan's globals;
`variation_findings` 0.57 s; `heuristic_findings` 0.41 s; decoding, joiner, and tag findings
0.13 to 0.15 s each. A single C-level pass is still not interrupted. The longest left is the
YARA-X scan, which has its own timeout.

## Checks

- `tests/test_fold_deadline.py`: an expired budget stops folding in its callbacks and in its
  translate pieces, and 300 random strings fold the same with a budget (checks every 3 matches,
  pieces of 7 characters) as without.
- `tests/test_pdf_text_folding.py`: the three tests that replace `scanner.folded_text` with a
  stand-in now take and pass the budget. With the old one-argument stand-ins they failed on the
  branch (`content scan failed`, a `TypeError`) and passed on the base.
- `uv run pytest -q -k "deadline or timeout or fold or budget"`: 132 passed.
- `yara-gate conform`: pass, 161 fixtures, 483 checks, 0 changed verdicts, 0 changed findings.
- `docs/research/probe_rule_coverage.py --verify`: exit 0, `failures` empty.
- `docs/verification/check_worst_case_timing.py`: pass, 126 inputs of 4 MiB.
- Ruff check and format, `mypy --strict src scripts`, `check_text_controls.py`: pass.

Not run here: the full pytest suite, `selftest`, and the Windows job, which hosted CI runs.
