# The PDF encryption walk looks at the deadline on bytes it skips

Date: 2026-12-08. Base: `main` at `a2d276a`. YARA-X 1.24.0, 89 bundled rules, Linux container,
Python 3.12, no vendor packs, `--timeout 2`. Inputs are written for the run and hold no
payload: a PDF header, a comment that names `/Encrypt`, and 60 MiB of one byte.

## Observed

| Input | `a2d276a` | Change |
| --- | --- | --- |
| a one-page PDF (control) | clean, 1 s | clean, 1 s |
| `%PDF-1.4`, `% /Encrypt`, then 60 MiB of `)` | incomplete (`timeout`) after 12 s | incomplete (`timeout`) after 2 s |
| `%PDF-1.4`, `% /Encrypt`, then `(` and 60 MiB of `a` | incomplete (`timeout`) after 4 s | incomplete (`timeout`) after 2 to 3 s |

Both base rows failed closed, 2 to 10 seconds past the deadline. Under `cProfile` the first
spent 24 of 26 s in `_pdf_top_tokens` (`heuristics.py`), 63 million regex calls, called from
`pdf_encrypted`. That walk looked at the deadline once per 4,096 tokens it yielded, and a run
of bytes the lexer does not match, a run of separators, or the body of a string yields none.

## The change

`_pdf_top_tokens` takes the `check` callable and calls it every 4,096 steps of its own loop,
the first step included, and `_skip_pdf_string` every 65,536 bytes of a string. `pdf_encrypted`
passes its `check` down and no longer counts tokens itself. What the walk yields is unchanged.

## Checks

- `tests/test_heuristics.py::test_whole_file_walks_look_at_the_deadline`: two new cases, a run
  of `)` and one unclosed string; both fail on `a2d276a`'s `heuristics.py` (`DID NOT RAISE`).
- `pytest tests/test_heuristics.py tests/test_scanner.py`: 295 passed.
- `docs/verification/check_worst_case_timing.py`: `PASS: 126 adversarial inputs, each exactly
  4 MiB` (418 s on this container).

## Leads from the same sweep, not reproduced

A read-only sweep named other loops that may run past the deadline on 100 MiB inputs:
`base64_run_signals` and its helpers, one HTML tag with a very long attribute list or `style`
value (`htmlhidden.py`), `_whitespace` in `pdfxref.py`, `odf_flat_object_findings`, and the
flag-sequence substitution in `tag_findings`. None was run. An unclosed literal string in a
page content stream (`pdftext.py` `_literal`), which the sweep ranked first, stopped at 3 s
under `--timeout 2` on a 60 MiB stream, so it was dropped.
