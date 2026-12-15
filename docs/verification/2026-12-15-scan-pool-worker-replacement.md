# `ScanPool`: replacing a worker that died waiting or ran out of memory (2026-12-15)

Source: `main` at `6abef11`, branch `claude/dreamy-pascal-cku6xd-pool`. Linux x86_64 (4 CPUs),
Python 3.12, YARA-X 1.25.0, a disposable copy of the 89 bundled rules, no vendor packs. Every
input is inert text or a zip of it.

`AGENTS.md` says a pool worker that is killed at the hard deadline, dies, or goes over its Linux
`RLIMIT_DATA` "is replaced before its next job". Two of those three did not hold, and an
out-of-range `kill_after_s` turned the hard deadline off without saying so.

## On the base revision

Each line below is a script run against `src/yara_gate/pool.py` at `6abef11`.

1. **A worker that died while it waited answered the next job `incomplete`.**
   - Setup: one worker, a clean scan, then `SIGKILL` to the idle worker, then a scan of the same
     five bytes.
   - Result: the second scan was `incomplete` with `worker failed`, and the third was `clean`.
   - Cause: `_Worker.run` handed the job to the dead process because it checked only that one
     had been started.
   - The answer failed closed, but the caller held an item that nothing was wrong with.
2. **A `kill_after_s` past `threading.TIMEOUT_MAX` disabled the hard deadline.**
   - Setup: `inf` and `1e10`, then a scan with the worker stopped by `SIGSTOP`, the way a hung
     native parser stops it.
   - Result: each scan's watchdog `Timer` died on its own thread with `OverflowError`, and the
     call was still waiting 5 s later.
   - `NaN`, `0`, and `-1` were accepted too. Each made every scan `incomplete` with
     `hard deadline` in about 0.1 s, so the pool never scanned.
3. **A worker that ran out of memory stayed in service with less room.**
   - Setup: a 24 MiB flood of `&b;` in a zip, under a 256 MiB limit.
   - Result: the flood was `incomplete` with `content scan failed`, and the worker that gave it
     took the next job. Its `VmData` was 54 MB after a scan of 6 MiB of words before the flood,
     107 MB after the flood, and 130 MB after each of three more scans of the same words.
   - Then 64 MiB of plain report text was `clean` in a new worker and `incomplete`
     (`content scan failed`) in the one that had run out, in three runs out of three.
   - Below 64 MiB (8 to 56 MiB) both workers answered `clean`.

## The change

- `_Worker.run` asks whether the process is alive before it hands over a job, and replaces it
  when it is not.
- `_Worker.run` stops the worker after an answer whose reason is `scan failed` or
  `content scan failed`, as it already did after `max_scans`. Those are the reasons the
  scanner gives when an exception it did not expect ends a scan, and `MemoryError` is one.
  The strings are now `SCAN_FAILED` and `CONTENT_SCAN_FAILED` in `models.py`, used by
  `scanner.py`, `replay.py`, and `pool.py`; their text is unchanged.
- `ScanPool()` raises `ValueError` unless `0 < kill_after_s <= threading.TIMEOUT_MAX`. This is
  checked on the default (`timeout_s + 30`) too. `NaN` fails the comparison.

A rules tree that fails to compile does not cause a restart on every call: its scans are
`incomplete` with `local rule compile failed` or `no rules compiled`, not `scan failed`.

## On the branch

| Run | Base | Branch |
| --- | --- | --- |
| Idle worker killed, then a clean input | `incomplete`, `worker failed` | `clean` |
| `kill_after_s` `inf`, `1e10`, `NaN`, `0`, `-1` | accepted (see above) | `ValueError` at construction |
| `kill_after_s = threading.TIMEOUT_MAX` | | `clean`, no thread error |
| 64 MiB text after a flood, 256 MiB limit | `incomplete`, `content scan failed` (3 of 3) | `clean` (2 of 2) |
| Flood under 160 and 256 MiB | same worker after it | a new worker after it, next scan `clean` |

A replacement costs about 0.25 s, the time a new worker took to start, load the compiled rules
from the cache, and scan five bytes. A scan of five bytes on a running worker took 2 to 3 ms.

`tests/test_pool.py` gains three tests. Its memory test now also checks the worker is replaced.
The 7 new cases fail on `6abef11` and pass on the branch, and the file's 14 tests pass. Focused
`tests/test_replay.py` and `tests/test_scanner.py` runs over failed scans and replay pass (46).
Ruff, `ruff format --check`, and `mypy --strict src scripts` pass.

## Not established

- The TLA+ model in [`scan_pool_model/`](scan_pool_model/Pool.tla) was not extended to idle
  death or to replacing a worker after an answer, and TLC was not run again. Neither change
  alters which answers a job can get, only which worker gives the next one.
- Retiring a worker after an unexpected error adds about 0.25 s to the next scan. An input that
  makes the scanner raise cheaply would cost a worker that much more per item. No such input
  is known; `MemoryError` needs a large input.
- macOS and Windows were not run locally. The memory test is Linux-only, as before.
