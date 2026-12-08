# Names that are not UTF-8, a path that cannot exist, and five smaller refusals

Date: 2026-12-08. Base: `main` at `de8a264`. YARA-X 1.24.0, 89 bundled rules, Linux (ext4),
Python 3.12, no vendor packs. Each row was run through the installed `yara-gate` command on
`de8a264` and on this change, with a disposable rules copy and a disposable `--home`. Inputs
are inert text written for the run.

## Observed

| Input | `de8a264` | Change |
| --- | --- | --- |
| `scan <home>/inbox`, the inbox holding a symlink named `l\xff.txt` and a text file | `incomplete: 'utf-8' codec can't encode character '\udcff'`; both entries stay in the inbox | the symlink is `incomplete … reason=symlink rejected` and moves to `quarantine/_rejected/`; the text file is clean and moves to `clean/` |
| `watch`, the inbox holding a directory named `d\xff` and a text file | the watcher prints the same message and exits 2, and does so again on every start; the text file is never read | the directory moves to `_rejected/` with a report, the text file is clean, and the watcher keeps running |
| `scan <dir>`, the directory holding such a symlink before a text file | same message, exit 2; the text file is not scanned | the symlink is `symlink not followed`, the text file is clean, exit 2 |
| `scan notes.txt/x report.pdf` (a path through a regular file, then a file) | `incomplete: NotADirectoryError`, exit 2; the second file is not scanned | the same line for the first path, then the second file's result; exit 2 |
| a rule file `vendor/pack1/hunt_0123456789ab.yar` with `status = "candidate"` and a text that matches it | clean, 89 rules compiled, no skip recorded | block, as under any other file name; the same file in `local/` is still a candidate (clean) |
| `hunt`, `rules promote`, then the same `hunt` again | the promoted rule is replaced by a candidate: `verdict_on_match = "advisory"`, `status = "candidate"`; exit 0 | `incomplete: hunt_<12 hex>.yar is already promoted`, exit 2; the file is unchanged |
| demo `POST /api/scan` with `{"text": <5,000-digit integer>}` | connection closed with no response; a traceback on the server's stderr | 400 `bad json` |
| demo `PUT /`, `HEAD /`, `GET /` and 70,000 letters | 501, 501, 414 as the HTTP library's HTML page, no `Content-Security-Policy` | the same status as a JSON error with `default-src 'none'`, `nosniff`, and `Connection: close` |
| `release <sha>` whose stored report is 200,000 `[` | a traceback (`RecursionError`), exit 1 | `release refused: stored report is not readable`, exit 2; nothing moved |

In every base row the scan failed closed: nothing reached `clean/` that should not have. The
first two are a contract matter all the same. Intake says a symlink or a dropped directory
moves to `quarantine/_rejected/`, and one entry with such a name stopped every later intake
until someone removed it by hand. The vendor row is the loader contract: only hunt's own file
in `local/` is a candidate.

## The change

- `_reject_entry` (`quarantine.py`) and `_refuse_path` (`cli.py`) hash a name's own bytes
  (`os.fsencode`) for the report identifier in place of encoding it as UTF-8.
- `_scan_path` (`cli.py`) reports any `OSError` from the first `lstat` as that path's
  incomplete result, as it did a missing path.
- `is_candidate` (`rules.py`) takes the rules root and holds only for a file directly in
  `<root>/local`.
- `hunt` (`hunt.py`) refuses to write over a file of its name that is no longer a candidate.
- The demo handler (`demo.py`) treats every decoder `ValueError` as bad JSON and answers the
  HTTP library's own refusals through `_send`.
- `release_file` (`quarantine.py`) refuses a stored report the decoder cannot nest into.

## Checks

| Check | Result |
| --- | --- |
| Six tests added (`test_quarantine.py`, `test_cli.py`, `test_rules.py`, `test_hunt.py`, `test_demo.py`, `test_release.py`) | all pass; all six fail on `de8a264`'s `src/` |
| `tests/test_hunt.py`, `test_rules.py`, `test_quarantine.py`, `test_cli.py`, `test_release.py` in full | pass |
| `docs/verification/check_intake.py`, `check_scan_only.py` | `intake check passed`; `scan-only checks passed (7 cases, linux)` |
| `ruff check`, `ruff format --check`, `mypy --strict src scripts` | clean |

The non-UTF-8 name test skips on a file system that refuses such a name (APFS, NTFS), so the
hosted macOS and Windows jobs do not run it; it ran here.

## Found and left

- `scan ""` scans the current directory, and exits 0 when that directory is empty, because
  an empty path is `.`. Making it incomplete is a scan that fails where it passed, which is
  the maintainer's call.
- `conform --agreement --policy agent-strict` gives `fixture was not scanned` for every line:
  the kit scans three policies and the option accepts four.
- `heuristic_ooxml_oleobject` is advisory on any file that is not text and whose name holds
  `oleobject`, such as `oleobject.xml.gz`. No installed file here is one.
- `.lzma`, `.Z`, lzip, and raw zlib streams are not opened and not named as unsupported, so
  an attack inside one is read as its compressed bytes.
