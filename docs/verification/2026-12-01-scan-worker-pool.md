# `ScanPool`: a bounded worker pool with a hard deadline and a memory limit (2026-12-01)

Source: `main` at `e57ed12`, branch `claude/scan-worker-pool`. Linux x86_64 (4 CPUs, 15 GiB),
Python 3.12.3, YARA-X 1.24.0, 89 compiled local rules, no vendor packs. The lead is finding 7
of [#376](https://github.com/cgfixit/yara-gate/issues/376), decision 4 of the owner's
December 1 decisions: a bounded worker pool with queue limits.

## The problem on the base revision

`scan_bytes` runs in the caller's process. Its 30 s deadline is checked between steps
(`AGENTS.md`: "The deadline does not hard-preempt third-party parsers"), and no budget bounds
process memory ([threat model](../threat_model.md), TM-002). `replay` already scans in a child
it kills at a deadline, one process per item. A service calling the library had no bounded,
reusable equivalent. **Verified** on `e57ed12`: `import yara_gate.pool` raises
`ModuleNotFoundError`.

## Model

[`scan_pool_model/Pool.tla`](scan_pool_model/Pool.tla), checked with TLC 1.8.0
(`java -cp tla2tools.jar tlc2.TLC -workers 1 -config Pool.cfg Pool.tla`): one worker, three
jobs, room for two. `354 distinct states found`, `Model checking completed. No error has been
found`. These rules hold in every reachable state:

- `Bounded`: at most two jobs are waiting or running.
- `OneJobPerWorker`: a busy worker runs exactly one job, and an idle one none.
- `KilledIsNeverAVerdict`: a job whose worker was killed or died answers `incomplete`.
- `EveryAcceptedJobAnswers` (liveness, with fairness on starting, answering, and
  respawning): an accepted job ends with a verdict, `incomplete`, or a refusal on close.

The pstack statechart tool, which draws the chart from the same spec, failed twice in its
parser (`Cannot read properties of undefined (reading 'tag')`), so the chart below is drawn
from the spec by hand.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Scanning: the worker takes the next file
    Scanning --> Idle: the worker returns its verdict
    Scanning --> Replacing: deadline passed or worker died [answer: incomplete]
    Replacing --> Idle: a fresh worker starts
    Idle --> Closed: the pool closes [waiting calls: PoolClosed]
    Scanning --> Closed: the pool closes [the running scan finishes]
```

A call made while every worker is scanning and `max_pending` calls already wait raises
`PoolBusy` without entering the chart.

## The change

`src/yara_gate/pool.py` adds `ScanPool`, `PoolBusy`, and `PoolClosed`. Workers start with
`spawn` on every platform, keep their compiled rules, and run `scan_bytes`. The parent waits
on the pipe for `kill_after_s` seconds (`timeout_s` + 30 by default), then kills the worker
and answers `incomplete` (`hard deadline`). EOF, a reply that is not a `ScanResult`, or a
record whose SHA-256 is not that of the bytes sent answers `incomplete` (`worker failed`). A
stopped worker restarts on its next job. On Linux each worker runs under `RLIMIT_DATA`
(`memory_bytes`, 2 GiB by default).

**Why `RLIMIT_DATA`, not `RLIMIT_AS`.** Both left a scan of a short text working and stopped a 3 GiB
allocation (`RLIMIT_AS` at 2,048 MiB, `RLIMIT_DATA` at 1,024 and 2,048 MiB). YARA-X runs its
rules in wasmtime, which reserves address space it does not write, so an address-space limit
can fail on a larger rule set while `RLIMIT_DATA` counts the private memory a scan writes.
This is judgment from the documented semantics, not a measured failure.

## Verified by running the code

`uv run python docs/research/probe_scan_pool.py <rules>` (the probe this change adds), with a
disposable copy of `rules/local`: **19/19 passed**.

| Transition | What ran | Result |
| --- | --- | --- |
| Verdict | 4 inputs × policies, pool against `scan_bytes` | every record equal, apart from timings |
| Memory limit | `memory_limited` on Linux | `True` |
| Deadline | 4.4 MB scan, `kill_after_s=0.2` | `incomplete`, `hard deadline` after 0.22 s, exit 2; worker pid gone |
| Recovery | next scan, same pool | a new pid answers `advisory` |
| Crash | `SIGKILL` to the worker mid-scan | `incomplete`, `worker failed`; the next scan answers |
| Memory | 60 MB of text, 200 MiB cap | `incomplete` (`content scan failed`); uncapped peak RSS 233 MiB, clean; 400 MiB cap, clean; the next scan answers |
| Back-pressure | 1 worker, `max_pending=0`, one scan running | the second call raises `PoolBusy`; after the scan the room returns |
| Close | 1 scan running, 1 waiting | running scan finishes (`clean`); waiter and later call get `PoolClosed`; `multiprocessing.active_children()` is empty |
| Recycling | `max_scans=2`, 5 scans | worker pids `[12880, None, 12882, None, 12884]` |
| Concurrency | 24 calls, 8 threads, 3 workers | every answer right (`block` for the attack, `clean` for the rest) |

The documented example in [integrations](../integrations.md#a-bounded-worker-pool) was run as
written: `block ['agent_prompt_injection_phrases'] True`.

| Check | Command | Result |
| --- | --- | --- |
| Focused tests | `pytest tests/test_pool.py` | 4 passed in 10.45 s |
| Lint and types | `ruff check`, `ruff format --check`, `mypy --strict src scripts` | pass |

## Review findings (Codex, on `63fb274`)

Each was reproduced on `63fb274` before it was fixed, and each fix has a test in
`tests/test_pool.py` that fails on `63fb274`.

| Finding | Reproduced on `63fb274` | Fix | After |
| --- | --- | --- | --- |
| P1: a call interrupted while its worker scans returns that worker to the pool with its reply unread | `SIGALRM` raising `KeyboardInterrupt` 0.3 s into a `default` call; the next call, `agent-ingest` on the same bytes, got `advisory` with `policy=default`: a block reported as an advisory | A worker whose `run` did not return is killed before it is given back; an answer is also refused unless its digest, policy, and path are the call's | `block`, `agent-ingest` |
| P2: the deadline held only until the reply began to arrive | A frame header written and the body withheld: `run` returned after 2.00 s with a 0.05 s deadline; with no body it never returned | A watchdog timer kills the child at the deadline, so a blocked send or receive ends when the pipe closes; it is joined before the process is reaped | `hard deadline` at 0.05 s |
| P2: the worker held the last input while receiving the next | `_serve` with the scanner stubbed, 48 MiB jobs, spawn: at 120 to 160 MiB the old loop answered the first and died on the second | The job and its bytes are dropped once scanned, and the result once sent | all three answered at 120 to 160 MiB; both versions pass from 170 MiB |
| P2: an input over 100 MiB lost the scanner's size-limit record and was hashed in the parent | 100 MiB + 1 byte answered `worker failed` with a computed digest | Such an input gets `scan_bytes`'s own record before any IPC (it returns before hashing or loading rules) | `file exceeds 100MB`, unknown digest, equal to `scan_bytes` |

| P2 (security review): the parent copied the whole input before the room and size checks | A one-worker pool with no waiting room, one scan running: refusing a 100 MiB `memoryview` took 105 ms and peaked at 100 MiB in the parent; a 300 MiB `bytearray` peaked at 302 MiB | The size is read from a `memoryview` and the room taken before any copy; an oversized input is answered from its first `MAX_FILE_BYTES + 1` bytes, the most `scan_bytes` reads | `PoolBusy` in 0 ms with 0 MiB copied; the 300 MiB input peaks at 102 MiB |

The deadline finding of the security review (a 101 MiB send held the caller past a 1 ms
deadline) is covered by the two fixes above: the watchdog includes the send, and an input
over the limit is never sent.

After the fixes: `pytest tests/test_pool.py`, 8 passed; `probe_scan_pool.py`, 19/19.

## Limits

- The memory limit is Linux only. macOS accepts `setrlimit` and does not enforce it, and
  Windows has no `resource` module; there `memory_limited` is `False` and the hard deadline
  is the only bound. The hosted macOS and Windows runs exercise that path in CI only.
- A scan under the limit that raises `MemoryError` inside the scanner returns `incomplete`
  from a live worker, which then keeps serving. The worker is not replaced for that.
- The pool bounds each scan, not the host: `workers × memory_bytes` must fit the machine.
  Time spent waiting for a worker is bounded only by `max_pending`, not by a deadline.
- Starting a worker imports the scanner (about one second here); the first scan after a
  kill or recycle pays it.
- `spawn` re-imports the caller's main module, so a script that builds a pool needs an
  `if __name__ == "__main__":` guard.
