"""Check inbox disposition against the intake model, then replay it on the real scanner.

TLC checks docs/verification/intake_model/Intake.tla. This script then drives
process_inbox_file on inert fixtures in a disposable home and asserts the same
invariants the model states. A crash between the report and relocation is
injected by making _relocate raise. Exit 0 only when the model holds, the
broken model fails, and the real runs match.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MODEL = Path(__file__).resolve().parent
TLA_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar"


def _fail(message: str) -> None:
    raise SystemExit(message)


def _jar_ready(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 1_000_000


def _jar(*, skip_download: bool) -> Path:
    env = os.environ.get("TLA2TOOLS")
    if env:
        path = Path(env).expanduser().resolve()
        if _jar_ready(path):
            return path
        _fail(f"TLA2TOOLS={env} is missing or too small to be the TLC jar")
    cache = Path(tempfile.gettempdir()) / "yara-gate-tla2tools-1.8.0.jar"
    if _jar_ready(cache):
        return cache
    if skip_download:
        _fail("TLC jar missing or too small, and --skip-download was set")
    print(f"downloading {TLA_URL}", flush=True)
    partial = cache.with_suffix(".jar.part")
    try:
        urllib.request.urlretrieve(TLA_URL, partial)
        if not _jar_ready(partial):
            _fail("TLC jar download failed")
        partial.replace(cache)
    finally:
        partial.unlink(missing_ok=True)
    return cache


def _tlc(jar: Path, config: Path) -> subprocess.CompletedProcess[str]:
    java = shutil.which("java")
    if java is None:
        _fail("java is not on PATH")
    with tempfile.TemporaryDirectory(prefix="yara-gate-tlc-") as raw:
        work = Path(raw)
        shutil.copy2(MODEL / "Intake.tla", work / "Intake.tla")
        shutil.copy2(config, work / config.name)
        return subprocess.run(  # noqa: S603 - java resolved from PATH, fixed arguments
            [
                java,
                "-cp",
                str(jar),
                "tlc2.TLC",
                "-workers",
                "1",
                "-config",
                config.name,
                "Intake.tla",
            ],
            cwd=work,
            capture_output=True,
            text=True,
            check=False,
        )


def _rules_copy(root: Path) -> Path:
    rules = root / "rules"
    shutil.copytree(REPO / "rules" / "local", rules / "local")
    shutil.copy2(REPO / "rules" / "rules.lock", rules / "rules.lock")
    return rules


def _home(root: Path) -> Path:
    home = root / "home"
    (home / "inbox").mkdir(parents=True)
    return home


def _place(home: Path, digest: str) -> str:
    if (home / "clean" / digest).is_dir():
        return "clean"
    if (home / "blocked" / digest).is_dir():
        return "blocked"
    if (home / "quarantine" / digest).is_dir():
        return "quarantine"
    return "missing"


def _replay() -> None:
    from yara_gate import quarantine, showcase
    from yara_gate.models import ScanPolicy, Verdict

    cases = {case.id: case for case in showcase.CASES}
    wanted = {
        "plain": ("clean", "clean"),
        "advisory": ("advisory", "clean"),
        "json_depth": ("incomplete", "quarantine"),
    }
    with tempfile.TemporaryDirectory(prefix="yara-gate-intake-model-") as raw:
        root = Path(raw)
        rules = _rules_copy(root)
        for case_id, (verdict, place) in wanted.items():
            home = _home(root / case_id)
            paths = quarantine.GatePaths(home)
            src = paths.inbox / cases[case_id].name
            src.write_bytes(cases[case_id].payload)
            result = quarantine.process_inbox_file(
                paths, src, rules_dir=rules, policy=ScanPolicy.default
            )
            if result.verdict.value != verdict:
                _fail(f"{case_id}: verdict {result.verdict.value}, expected {verdict}")
            got = _place(home, result.sha256)
            if got != place:
                _fail(f"{case_id}: place {got}, expected {place}")
            report = home / "reports" / f"{result.sha256}.json"
            if not report.is_file():
                _fail(f"{case_id}: report missing after disposition")
            if (home / "inbox" / cases[case_id].name).exists():
                _fail(f"{case_id}: inbox entry still present")
            if paths.pending_intake.exists():
                _fail(f"{case_id}: pending marker still present after intake")
            print(f"replay {case_id}: {result.verdict.value} -> {got}")

        home = _home(root / "ingest")
        paths = quarantine.GatePaths(home)
        src = paths.inbox / cases["advisory"].name
        src.write_bytes(cases["advisory"].payload)
        result = quarantine.process_inbox_file(
            paths, src, rules_dir=rules, policy=ScanPolicy.agent_ingest
        )
        if result.verdict is not Verdict.block:
            _fail(f"agent-ingest advisory: verdict {result.verdict.value}, expected block")
        if _place(home, result.sha256) != "blocked":
            _fail("agent-ingest advisory did not land in blocked/")
        if not (home / "reports" / f"{result.sha256}.json").is_file():
            _fail("agent-ingest: report missing after disposition")
        if (home / "inbox" / cases["advisory"].name).exists():
            _fail("agent-ingest: inbox entry still present")
        if paths.pending_intake.exists():
            _fail("agent-ingest: pending marker still present after intake")
        print("replay advisory under agent-ingest: block -> blocked")

        home = _home(root / "resubmit")
        paths = quarantine.GatePaths(home)
        src = paths.inbox / cases["plain"].name
        src.write_bytes(cases["plain"].payload)
        first = quarantine.process_inbox_file(
            paths, src, rules_dir=rules, policy=ScanPolicy.default
        )
        if first.verdict is not Verdict.clean or _place(home, first.sha256) != "clean":
            _fail("resubmit setup did not admit the first copy")
        bad = root / "bad-rules"
        shutil.copytree(rules, bad)
        (bad / "local" / "zz_bad.yar").write_text("rule x { condition: nope }\n", encoding="utf-8")
        src.write_bytes(cases["plain"].payload)
        second = quarantine.process_inbox_file(paths, src, rules_dir=bad, policy=ScanPolicy.default)
        if second.verdict is not Verdict.incomplete:
            _fail(f"resubmit: verdict {second.verdict.value}, expected incomplete")
        if (home / "clean" / first.sha256).exists():
            _fail("resubmit left the earlier copy in clean/")
        if _place(home, first.sha256) != "quarantine":
            _fail("resubmit did not hold the incomplete copy in quarantine/")
        print("replay resubmit: earlier clean copy returned through quarantine")

        home = _home(root / "crash")
        paths = quarantine.GatePaths(home)
        src = paths.inbox / cases["plain"].name
        src.write_bytes(cases["plain"].payload)
        original = quarantine._relocate

        def boom(home_paths: quarantine.GatePaths, result: object) -> None:
            raise RuntimeError("injected crash after the report")

        quarantine._relocate = boom  # type: ignore[method-assign]
        try:
            try:
                quarantine.process_inbox_file(
                    paths, src, rules_dir=rules, policy=ScanPolicy.default
                )
            except RuntimeError as exc:
                if "injected crash" not in str(exc):
                    raise
            else:
                _fail("injected crash did not stop relocation")
        finally:
            quarantine._relocate = original  # type: ignore[method-assign]
        slots = [
            p.name for p in (home / "quarantine").iterdir() if p.is_dir() and p.name != "_rejected"
        ]
        if len(slots) != 1:
            _fail(f"crash replay expected one quarantine slot, found {slots}")
        digest = slots[0]
        if _place(home, digest) != "quarantine":
            _fail("crash after the report moved the copy out of quarantine/")
        if not (home / "reports" / f"{digest}.json").is_file():
            _fail("crash after the report left no report")
        if (home / "clean" / digest).exists():
            _fail("crash after the report still admitted the copy")
        print("replay crash after report: stayed in quarantine with a report")

        home = _home(root / "recover")
        paths = quarantine.GatePaths(home)
        src = paths.inbox / cases["json_depth"].name
        src.write_bytes(cases["json_depth"].payload)
        original = quarantine._relocate

        def boom_incomplete(home_paths: quarantine.GatePaths, result: object) -> None:
            raise RuntimeError("injected crash after the report")

        quarantine._relocate = boom_incomplete  # type: ignore[method-assign]
        try:
            try:
                quarantine.process_inbox_file(
                    paths, src, rules_dir=rules, policy=ScanPolicy.default
                )
            except RuntimeError as exc:
                if "injected crash" not in str(exc):
                    raise
            else:
                _fail("incomplete crash replay did not stop relocation")
        finally:
            quarantine._relocate = original  # type: ignore[method-assign]
        quarantine.drain_inbox(paths, rules_dir=rules, policy=ScanPolicy.default)
        slots = [
            p.name for p in (home / "quarantine").iterdir() if p.is_dir() and p.name != "_rejected"
        ]
        if len(slots) != 1:
            _fail(f"recovery replay expected one quarantine slot, found {slots}")
        digest = slots[0]
        if _place(home, digest) != "quarantine":
            _fail("recovery moved an incomplete copy out of quarantine/")
        if (home / "clean" / digest).exists():
            _fail("recovery admitted an incomplete copy")
        if paths.pending_intake.exists():
            _fail("recovery left the pending marker in place")
        print("replay recovery: incomplete copy stayed in quarantine")

        home = _home(root / "report-fail")
        paths = quarantine.GatePaths(home)
        src = paths.inbox / cases["plain"].name
        src.write_bytes(cases["plain"].payload)
        original_write = quarantine.write_reports

        def no_space(*args: object, **kwargs: object) -> None:
            raise OSError(28, "No space left on device")

        quarantine.write_reports = no_space  # type: ignore[method-assign]
        try:
            try:
                quarantine.process_inbox_file(
                    paths, src, rules_dir=rules, policy=ScanPolicy.default
                )
            except OSError:
                pass
            else:
                _fail("failed report write still finished intake")
        finally:
            quarantine.write_reports = original_write  # type: ignore[method-assign]
        if any((home / "clean").iterdir()):
            _fail("failed report write still admitted a copy")
        if not paths.pending_intake.exists():
            _fail("failed report write cleared the pending marker")
        print("replay failed report write: copy stayed out of clean/")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--skip-download",
        action="store_true",
        help="fail if the TLC jar is not already cached or named by TLA2TOOLS",
    )
    args = parser.parse_args()
    jar = _jar(skip_download=args.skip_download)
    honest = _tlc(jar, MODEL / "Intake.cfg")
    sys.stdout.write(honest.stdout)
    sys.stderr.write(honest.stderr)
    combined = honest.stdout + honest.stderr
    if "Could not find or load main class tlc2.TLC" in combined:
        _fail(f"TLC jar is unreadable: {jar}")
    if honest.returncode != 0 or "No error has been found" not in honest.stdout:
        _fail("honest intake model failed")
    broken = _tlc(jar, MODEL / "IntakeBroken.cfg")
    sys.stdout.write(broken.stdout)
    sys.stderr.write(broken.stderr)
    if broken.returncode == 0 or "Invariant" not in (broken.stdout + broken.stderr):
        _fail("broken intake model did not fail an invariant")
    print("broken model: TLC found an invariant violation, as required")
    _replay()
    print("INTAKE MODEL PASS")


if __name__ == "__main__":
    main()
