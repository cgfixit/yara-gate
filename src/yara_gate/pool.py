"""A bounded pool of scan workers for a service that scans what it ingests.

``scan_bytes`` runs in the caller's process. Its deadline is checked between steps, so a
third-party parser that never returns, or an input that drives memory up, stalls or kills the
caller. ``ScanPool`` runs each scan in a long-lived child process instead, as ``replay`` does
for one item:

- at most ``workers`` scans run at once, and at most ``max_pending`` more wait for a worker. A
  call past that raises ``PoolBusy`` at once, before any work, so the caller can retry later
  or hold the item;
- the parent kills a worker whose scan is still running ``kill_after_s`` seconds after it was
  handed over, and the answer is ``incomplete`` (``hard deadline``). ``kill_after_s`` must be
  positive and no more than ``threading.TIMEOUT_MAX``, or the pool is not built: a watchdog
  timer cannot wait longer. A worker that dies, or a reply for other bytes, is ``incomplete``
  too (``worker failed``). Every accepted call gets one answer, and none of those answers is
  clean;
- on Linux each worker runs under ``RLIMIT_DATA`` when ``memory_bytes`` is set. A scan that
  runs out of it returns or dies, so its answer is ``incomplete``. ``memory_limited`` says
  whether the limit is in force: macOS does not enforce it and Windows has no such limit, and
  there the deadline is the only bound;
- a worker keeps its compiled rules between scans and is replaced after ``max_scans`` scans,
  after it is killed, after it dies (while it waits for a job too, so the next job goes to a
  new worker), and after a scan that an error the scanner did not expect ended (``scan
  failed`` or ``content scan failed``, as running out of memory under the limit gives): a
  worker that ran out once can keep memory it no longer uses and fail a later scan a new
  worker would finish.

The answer is the ``ScanResult`` ``scan_bytes`` gives, so its policy, exit code, and report
are read as for any other scan. Nothing is written to disk and no gate home is touched. Under
the ``spawn`` start method, which the pool uses on every platform, a script that creates a
pool must guard its entry point with ``if __name__ == "__main__":``.
"""

from __future__ import annotations

import hashlib
import multiprocessing
import queue
import sys
import threading
from dataclasses import replace
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from pathlib import Path, PurePosixPath
from types import TracebackType
from typing import Any

from yara_gate.content import MAX_FILE_BYTES
from yara_gate.models import (
    CONTENT_SCAN_FAILED,
    SCAN_FAILED,
    ScanPolicy,
    ScanResult,
    result_from_findings,
)

HARD_DEADLINE = "hard deadline"
WORKER_FAILED = "worker failed"
# How long a new worker has to import the scanner, prepare rules and say it is ready.
_START_SECONDS = 120.0
# The worker is killed this long after the scanner's own deadline should have ended the scan.
KILL_GRACE = 30.0
# How often a caller that waits for a worker looks to see whether the pool has closed.
_WAIT_STEP = 0.1
# Answers after which the worker is replaced: an error the scanner did not expect ended the scan.
_UNEXPECTED = frozenset({SCAN_FAILED, CONTENT_SCAN_FAILED})


class PoolBusy(RuntimeError):
    """Every worker is scanning and ``max_pending`` calls already wait: nothing was scanned."""


class PoolClosed(RuntimeError):
    """The pool was closed before this call had a worker: nothing was scanned."""


def _limit_memory(memory_bytes: int | None) -> bool:
    """Apply ``RLIMIT_DATA`` in this process and say whether it is in force. Only Linux
    enforces it (since 4.7 it counts private writable mappings, which is what a scan
    allocates, and not the address space a runtime only reserves)."""
    if memory_bytes is None or not sys.platform.startswith("linux"):
        return False
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_DATA, (memory_bytes, memory_bytes))
    except (ValueError, OSError):
        return False
    return True


def _serve(conn: Connection, rules_dir: Path | None, memory_bytes: int | None) -> None:
    """The worker: say whether the memory limit holds, then scan each job until told to stop."""
    limited = _limit_memory(memory_bytes)
    from yara_gate.rules import default_rules_dir, prepare_ruleset
    from yara_gate.scanner import scan_bytes

    prepare_ruleset(rules_dir or default_rules_dir())
    conn.send(limited)
    while True:
        try:
            job = conn.recv()
        except EOFError:
            return
        if job is None:
            return
        name, policy, timeout_s, data = job
        del job
        result = scan_bytes(
            data, name=name, timeout_s=timeout_s, rules_dir=rules_dir, policy=policy
        )
        # Under a memory limit, the next job's bytes arrive while these are still referenced
        # unless they are dropped first.
        del data
        conn.send(result)
        del result


def _first_bytes(view: memoryview, count: int) -> bytes:
    """The first ``count`` bytes of ``view``, copying no more than that when it is contiguous."""
    if view.c_contiguous:
        return bytes(view.cast("B")[:count])
    return view.tobytes()[:count]


class _Worker:
    """One child process and its end of the pipe. Started when first needed, and again after
    it is stopped, so a worker the pool killed is never handed another job."""

    def __init__(self, pool: ScanPool) -> None:
        self._pool = pool
        self._process: BaseProcess | None = None
        self._conn: Connection | None = None
        self.scans = 0

    def _start(self) -> Connection | None:
        """Start the child and wait until it says it is ready; None when it never does."""
        pipe: tuple[Connection, Connection] = self._pool._context.Pipe()
        parent, child = pipe
        process = self._pool._context.Process(
            target=_serve,
            args=(child, self._pool.rules_dir, self._pool.memory_bytes),
            daemon=True,
        )
        process.start()
        child.close()
        self._process, self._conn, self.scans = process, parent, 0
        try:
            if not parent.poll(_START_SECONDS):
                raise EOFError
            limited = parent.recv()
        except (EOFError, OSError):
            self.stop(kill=True)
            return None
        self._pool._limited(bool(limited))
        return parent

    def run(self, job: tuple[str, str, int, bytes], seconds: float) -> ScanResult | str:
        """The worker's answer to ``job``, or why there is none.

        A watchdog kills the child ``seconds`` after the job is handed over, so the deadline
        holds through sending the job and through receiving the whole reply, not only until
        the reply starts to arrive. Its death closes the pipe and ends a blocked send or
        receive here."""
        if self._process is not None and not self._process.is_alive():
            # It died while it waited for a job: the job goes to a new worker instead.
            self.stop(kill=True)
        conn = self._conn if self._process is not None else self._start()
        process = self._process
        if conn is None or process is None:
            return WORKER_FAILED
        expired = threading.Event()

        def expire() -> None:
            expired.set()
            process.kill()

        watchdog = threading.Timer(seconds, expire)
        watchdog.daemon = True
        watchdog.start()
        answer: object = None
        try:
            conn.send(job)
            answer = conn.recv()
        except Exception:
            # Any broken reply from the child (EOF, a closed pipe, a bad frame) is a failed scan.
            answer = None
        finally:
            watchdog.cancel()
            # The watchdog must have finished before this worker's process is reaped, so a
            # late kill never reaches a reused pid.
            watchdog.join()
        if expired.is_set():
            self.stop(kill=True)
            return HARD_DEADLINE
        self.scans += 1
        if not isinstance(answer, ScanResult):
            self.stop(kill=True)
            return WORKER_FAILED
        if self.scans >= self._pool.max_scans or answer.incomplete_reason in _UNEXPECTED:
            self.stop(kill=False)
        return answer

    def stop(self, *, kill: bool) -> None:
        process, conn = self._process, self._conn
        self._process = self._conn = None
        if process is None or conn is None:
            return
        if not kill:
            try:
                conn.send(None)
            except OSError:
                kill = True
            else:
                process.join(5)
        if process.is_alive():
            process.kill()
        process.join()
        conn.close()


class ScanPool:
    """Scan bytes in a bounded set of worker processes, each scan under a hard deadline.

    ``scan`` may be called from several threads at once; each call waits for a worker, runs
    its one scan, and returns its result. Use the pool as a context manager, or call
    ``close`` when done.
    """

    def __init__(
        self,
        *,
        rules_dir: Path | None = None,
        workers: int = 2,
        max_pending: int = 8,
        timeout_s: int = 30,
        kill_after_s: float | None = None,
        memory_bytes: int | None = 2 << 30,
        max_scans: int = 1000,
    ) -> None:
        if workers < 1 or max_pending < 0 or max_scans < 1 or timeout_s < 1:
            raise ValueError("workers, max_scans, and timeout_s must be at least 1")
        if memory_bytes is not None and memory_bytes < 1:
            raise ValueError("memory_bytes must be positive or None")
        kill_after = timeout_s + KILL_GRACE if kill_after_s is None else kill_after_s
        # A watchdog timer that cannot wait this long fails on its own thread and never kills.
        # NaN fails the comparison too.
        if not 0 < kill_after <= threading.TIMEOUT_MAX:
            raise ValueError("kill_after_s must be positive and at most threading.TIMEOUT_MAX")
        self.rules_dir = None if rules_dir is None else Path(rules_dir).absolute()
        self.timeout_s = timeout_s
        self.kill_after_s = kill_after
        self.memory_bytes = memory_bytes
        self.max_scans = max_scans
        self._context: Any = multiprocessing.get_context("spawn")
        self._room = threading.BoundedSemaphore(workers + max_pending)
        self._idle: queue.SimpleQueue[_Worker] = queue.SimpleQueue()
        self._workers = [_Worker(self) for _ in range(workers)]
        for worker in self._workers:
            self._idle.put(worker)
        self._lock = threading.Lock()
        self._closed = False
        self._memory: bool | None = None

    @property
    def memory_limited(self) -> bool | None:
        """Whether the last worker to start runs under the memory limit; None before any has."""
        return self._memory

    def _limited(self, limited: bool) -> None:
        self._memory = limited

    def scan(
        self,
        data: bytes,
        *,
        name: str = "input",
        policy: ScanPolicy | str = ScanPolicy.default,
    ) -> ScanResult:
        """Scan ``data`` in a worker and return its result, as ``scan_bytes`` would.

        Raises ``PoolBusy`` when the pool is full and ``PoolClosed`` when it has closed; in
        both cases nothing was scanned. A scan the worker did not finish is ``incomplete``.
        """
        if not isinstance(data, bytes | bytearray | memoryview):
            raise TypeError("ScanPool.scan needs bytes")
        chosen = ScanPolicy(policy)
        label = PurePosixPath(str(name).replace("\\", "/")).name or "input"
        if self._closed:
            raise PoolClosed("scan pool is closed")
        # Nothing is copied before the size and the room are known: the caller's bytes are
        # untrusted, and a full pool or an oversized input must not cost the service a copy.
        view = memoryview(data)
        if view.nbytes > MAX_FILE_BYTES:
            # The scanner refuses these before hashing or loading rules, and reads no more
            # than ``MAX_FILE_BYTES + 1`` of them; its own record (the size limit, the unknown
            # digest) is returned without sending the bytes anywhere.
            from yara_gate.scanner import scan_bytes

            head = data if type(data) is bytes else _first_bytes(view, MAX_FILE_BYTES + 1)
            return scan_bytes(
                head,
                name=label,
                timeout_s=self.timeout_s,
                rules_dir=self.rules_dir,
                policy=chosen,
            )
        if not self._room.acquire(blocking=False):
            raise PoolBusy("scan pool is full")
        try:
            payload = bytes(view)
            worker = self._borrow()
            answered = False
            try:
                job = (label, chosen.value, self.timeout_s, payload)
                answer = worker.run(job, self.kill_after_s)
                answered = True
            finally:
                # A call interrupted while the worker scans (KeyboardInterrupt, a signal
                # handler) leaves a reply in the pipe that the next call would read as its own.
                if not answered:
                    worker.stop(kill=True)
                self._give_back(worker)
        finally:
            self._room.release()
        digest = hashlib.sha256(payload).hexdigest()
        if (
            isinstance(answer, ScanResult)
            and answer.sha256 == digest
            and answer.policy is chosen
            and answer.path == label
        ):
            return answer
        reason = answer if isinstance(answer, str) else WORKER_FAILED
        failed = result_from_findings(
            sha256=digest, path=label, findings=[], incomplete_reason=reason
        )
        return replace(failed, policy=chosen)

    def _borrow(self) -> _Worker:
        while True:
            if self._closed:
                raise PoolClosed("scan pool is closed")
            try:
                return self._idle.get(timeout=_WAIT_STEP)
            except queue.Empty:
                continue

    def _give_back(self, worker: _Worker) -> None:
        # Under the lock that ``close`` drains under, so a worker given back as the pool
        # closes is either stopped here or drained there, never left running.
        with self._lock:
            if self._closed:
                worker.stop(kill=False)
            else:
                self._idle.put(worker)

    def close(self) -> None:
        """Stop every idle worker. A scan still running finishes, and its worker stops when it
        is given back; a call still waiting for a worker raises ``PoolClosed``."""
        with self._lock:
            self._closed = True
            while True:
                try:
                    self._idle.get_nowait().stop(kill=False)
                except queue.Empty:
                    return

    def __enter__(self) -> ScanPool:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()
