"""Check the inbox disposition TLA+ model with TLC and replay it against real intake.

Run from the repository root:
    uv run python docs/verification/intake_model/check_intake.py

Set TLA2TOOLS to a local tla2tools.jar to skip downloading TLC, or pass
--skip-download when the verified jar is already in the user cache.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPMessage
from pathlib import Path
from typing import Any, NoReturn
from unittest.mock import patch

import platformdirs

from yara_gate import quarantine
from yara_gate.models import ScanPolicy, ScanResult, Verdict
from yara_gate.quarantine import GatePaths
from yara_gate.rules import shipped_local_dir
from yara_gate.showcase import CASES, Case

MODEL_DIR = Path(__file__).resolve().parent
TLA_VERSION = "1.7.4"
TLA_URL = f"https://github.com/tlaplus/tlaplus/releases/download/v{TLA_VERSION}/tla2tools.jar"
TLA_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
DOWNLOAD_TIMEOUT_S = 60
# v1.7.4 is 2,274,532 bytes. Cap well above that so a redirect cannot fill the disk.
MAX_JAR_BYTES = 8 * 1024 * 1024


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leaves HTTPS, including to http:// on the same host."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise urllib.error.URLError(f"refusing non-HTTPS TLC redirect: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fail(msg: str) -> NoReturn:
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _cache_jar_path() -> Path:
    # A separate cache name: yara_gate.rules._clear_cache rmtree's user_cache_dir("yara-gate").
    cache_dir = Path(platformdirs.user_cache_dir("yara-gate-tlc"))
    cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return cache_dir / f"tla2tools-{TLA_VERSION}.jar"


def _ensure_jar(*, skip_download: bool) -> Path:
    env_jar = os.environ.get("TLA2TOOLS")
    if env_jar:
        path = Path(env_jar).expanduser().resolve()
        if not path.is_file():
            _fail(f"TLA2TOOLS does not point to a jar: {path}")
        return path
    cache = _cache_jar_path()
    if cache.is_file():
        actual = _sha256_file(cache)
        if actual == TLA_SHA256:
            return cache
        _fail(
            f"cached TLC jar digest mismatch at {cache}: "
            f"expected {TLA_SHA256}, got {actual} (remove it or set TLA2TOOLS)"
        )
    if skip_download:
        _fail(f"verified TLC jar missing at {cache}, and --skip-download was set")
    parsed = urllib.parse.urlparse(TLA_URL)
    if parsed.scheme != "https":
        _fail(f"refusing non-HTTPS TLC download URL: {TLA_URL}")
    print(f"downloading {TLA_URL}", flush=True)
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    tmp_path: Path | None = None
    digest = hashlib.sha256()
    try:
        try:
            with (
                opener.open(TLA_URL, timeout=DOWNLOAD_TIMEOUT_S) as resp,
                tempfile.NamedTemporaryFile(
                    dir=cache.parent,
                    prefix=f"tla2tools-{TLA_VERSION}-",
                    suffix=".jar.part",
                    delete=False,
                ) as tmp,
            ):
                tmp_path = Path(tmp.name)
                final = urllib.parse.urlparse(resp.geturl())
                if final.scheme != "https":
                    _fail(f"refusing non-HTTPS TLC download URL: {resp.geturl()}")
                declared = resp.headers.get("Content-Length")
                if declared is not None:
                    try:
                        length = int(declared)
                    except ValueError:
                        length = -1
                    if length > MAX_JAR_BYTES:
                        _fail(f"TLC jar Content-Length {length} exceeds {MAX_JAR_BYTES} bytes")
                got = 0
                while True:
                    chunk = resp.read(1 << 16)
                    if not chunk:
                        break
                    got += len(chunk)
                    if got > MAX_JAR_BYTES:
                        _fail(f"TLC jar exceeded {MAX_JAR_BYTES} bytes")
                    tmp.write(chunk)
                    digest.update(chunk)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            _fail(f"TLC download failed: {exc}")
        actual = digest.hexdigest()
        if actual != TLA_SHA256:
            _fail(f"downloaded TLC jar digest mismatch: expected {TLA_SHA256}, got {actual}")
        if tmp_path is None:
            _fail("TLC download produced no file")
        tmp_path.replace(cache)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return cache


def _run_tlc(jar: Path, cfg_name: str, *, expect_ok: bool, verify_digest: bool) -> str:
    if verify_digest:
        actual = _sha256_file(jar)
        if actual != TLA_SHA256:
            _fail(f"TLC jar digest mismatch at {jar}: expected {TLA_SHA256}, got {actual}")
    java = shutil.which("java")
    if java is None:
        _fail("java not found on PATH; install a JRE/JDK to run TLC")
    with tempfile.TemporaryDirectory(prefix="yara-gate-tlc-") as work:
        for name in ("Intake.tla", cfg_name):
            shutil.copy2(MODEL_DIR / name, Path(work) / name)
        proc = subprocess.run(  # noqa: S603 - fixed TLC arguments and verified jar path
            [
                java,
                "-XX:+UseParallelGC",
                "-cp",
                str(jar),
                "tlc2.TLC",
                "-workers",
                "1",
                "-cleanup",
                "-config",
                cfg_name,
                "Intake.tla",
            ],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    out = proc.stdout + proc.stderr
    if expect_ok:
        if proc.returncode != 0 or "Model checking completed. No error has been found." not in out:
            _fail(f"TLC failed on {cfg_name} (exit {proc.returncode}):\n{out}")
        return out
    if proc.returncode == 0 or "is violated" not in out:
        _fail(f"TLC did not catch the broken model in {cfg_name}:\n{out}")
    return out


def _places(home: Path, digest: str) -> list[str]:
    return [slot for slot in ("clean", "blocked", "quarantine") if (home / slot / digest).exists()]


def _report_json(home: Path, digest: str) -> dict[str, object]:
    path = home / "reports" / f"{digest}.json"
    if not path.is_file():
        _fail(f"missing JSON report for {digest}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        _fail(f"report is not a JSON object: {path}")
    return data


def _case_by_id(case_id: str) -> Case:
    for case in CASES:
        if case.id == case_id:
            return case
    _fail(f"unknown showcase case: {case_id}")


def _replay() -> None:
    with tempfile.TemporaryDirectory(prefix="yara-gate-intake-replay-") as tmp:
        root = Path(tmp)
        rules = root / "rules"
        shutil.copytree(shipped_local_dir(), rules / "local")

        cases: list[tuple[str, ScanPolicy, Verdict, str]] = [
            ("plain", ScanPolicy.default, Verdict.clean, "clean"),
            ("advisory", ScanPolicy.default, Verdict.advisory, "clean"),
            ("json_depth", ScanPolicy.default, Verdict.incomplete, "quarantine"),
            ("advisory", ScanPolicy.agent_ingest, Verdict.block, "blocked"),
        ]
        for idx, (slug, policy, expected_verdict, expected_place) in enumerate(cases):
            home = root / f"home-{idx}"
            paths = GatePaths(home)
            paths.ensure()
            case = _case_by_id(slug)
            payload = case.payload
            dropped = paths.inbox / case.name
            dropped.write_bytes(payload)
            result = quarantine.process_inbox_file(paths, dropped, rules_dir=rules, policy=policy)
            if result.verdict is not expected_verdict:
                _fail(
                    f"replay {slug} ({policy.value}): expected {expected_verdict.value}, "
                    f"got {result.verdict.value}"
                )
            places = _places(home, result.sha256)
            if places != [expected_place]:
                _fail(f"replay {slug} ({policy.value}): expected [{expected_place}], got {places}")
            report = _report_json(home, result.sha256)
            if report.get("verdict") != expected_verdict.value:
                _fail(
                    f"replay {slug} ({policy.value}): report verdict {report.get('verdict')} "
                    f"!= {expected_verdict.value}"
                )
            if paths.pending_intake.exists():
                _fail(f"replay {slug} ({policy.value}): pending marker left behind")
            if slug == "advisory":
                raw_report = (home / "reports" / f"{result.sha256}.json").read_text(
                    encoding="utf-8"
                )
                snippet = payload.decode("utf-8", errors="ignore").strip()[:32]
                if snippet and snippet in raw_report:
                    _fail("replay advisory: report leaked matched payload bytes")
            print(
                f"replay {slug} ({policy.value}): {result.verdict.value} -> {places[0]}",
                flush=True,
            )

        # Resubmission: an earlier clean copy must leave clean/ when resubmitted and incomplete.
        resubmit_home = root / "home-resubmit"
        resubmit_paths = GatePaths(resubmit_home)
        resubmit_paths.ensure()
        plain = _case_by_id("plain")
        first_drop = resubmit_paths.inbox / plain.name
        first_drop.write_bytes(plain.payload)
        first = quarantine.process_inbox_file(
            resubmit_paths, first_drop, rules_dir=rules, policy=ScanPolicy.default
        )
        if _places(resubmit_home, first.sha256) != ["clean"]:
            _fail("replay resubmit: first drop did not land in clean/")
        bad_rules = root / "bad-rules"
        (bad_rules / "local").mkdir(parents=True)
        (bad_rules / "local" / "broken.yar").write_text(
            "rule broken { condition: ", encoding="utf-8"
        )
        second_drop = resubmit_paths.inbox / plain.name
        second_drop.write_bytes(plain.payload)
        second = quarantine.process_inbox_file(
            resubmit_paths, second_drop, rules_dir=bad_rules, policy=ScanPolicy.default
        )
        if second.verdict is not Verdict.incomplete:
            _fail(f"replay resubmit: expected incomplete, got {second.verdict.value}")
        if _places(resubmit_home, first.sha256) != ["quarantine"]:
            _fail(
                "replay resubmit: expected only ['quarantine'], got "
                f"{_places(resubmit_home, first.sha256)}"
            )
        if _report_json(resubmit_home, first.sha256).get("verdict") != Verdict.incomplete.value:
            _fail("replay resubmit: stored report was not updated to incomplete")
        if resubmit_paths.pending_intake.exists():
            _fail("replay resubmit: pending marker left behind")
        print("replay resubmit: earlier clean copy returned through quarantine", flush=True)

        # Crash between write_reports and _relocate: report is written, copy stays in quarantine,
        # and the pending marker stays on disk so recovery can finish it.
        crash_home = root / "home-crash"
        crash_paths = GatePaths(crash_home)
        crash_paths.ensure()
        crash_drop = crash_paths.inbox / plain.name
        crash_drop.write_bytes(plain.payload)

        def boom(_home_paths: GatePaths, _result: ScanResult) -> None:
            raise RuntimeError("simulated crash before relocation")

        with patch.object(quarantine, "_relocate", side_effect=boom):
            try:
                quarantine.process_inbox_file(
                    crash_paths, crash_drop, rules_dir=rules, policy=ScanPolicy.default
                )
            except RuntimeError as exc:
                if "simulated crash" not in str(exc):
                    raise
            else:
                _fail("replay crash: simulated crash did not fire")

        digest = first.sha256
        if _places(crash_home, digest) != ["quarantine"]:
            _fail(f"replay crash: expected ['quarantine'], got {_places(crash_home, digest)}")
        if _report_json(crash_home, digest).get("verdict") != Verdict.clean.value:
            _fail("replay crash: report was not written before relocation")
        if not crash_paths.pending_intake.exists():
            _fail("replay crash: pending marker vanished before relocation finished")
        print("replay crash after report: stayed in quarantine with report and marker", flush=True)

        # Crash after _relocate and before marker.unlink(): recovery clears the stale marker
        # and preserves the clean/ copy and its report.
        post_reloc_home = root / "home-crash-post-relocate"
        post_reloc_paths = GatePaths(post_reloc_home)
        post_reloc_paths.ensure()
        post_reloc_drop = post_reloc_paths.inbox / plain.name
        post_reloc_drop.write_bytes(plain.payload)
        real_relocate = quarantine._relocate

        def relocate_then_crash(home_paths: GatePaths, result: ScanResult) -> None:
            real_relocate(home_paths, result)
            raise RuntimeError("simulated crash after relocation")

        with patch.object(quarantine, "_relocate", side_effect=relocate_then_crash):
            try:
                quarantine.process_inbox_file(
                    post_reloc_paths,
                    post_reloc_drop,
                    rules_dir=rules,
                    policy=ScanPolicy.default,
                )
            except RuntimeError as exc:
                if "simulated crash after relocation" not in str(exc):
                    raise
            else:
                _fail("replay crash after relocate: simulated crash did not fire")

        if _places(post_reloc_home, digest) != ["clean"]:
            _fail("replay crash after relocate: copy was not in clean/")
        if not post_reloc_paths.pending_intake.exists():
            _fail("replay crash after relocate: pending marker was already cleared")
        quarantine.drain_inbox(post_reloc_paths, rules_dir=rules, policy=ScanPolicy.default)
        if post_reloc_paths.pending_intake.exists():
            _fail("replay crash after relocate: recovery did not clear pending marker")
        if _places(post_reloc_home, digest) != ["clean"]:
            _fail("replay crash after relocate: recovery displaced clean/ copy")
        if _report_json(post_reloc_home, digest).get("verdict") != Verdict.clean.value:
            _fail("replay crash after relocate: report did not stay clean")
        print(
            "replay crash after relocate: recovery cleared marker and kept clean copy",
            flush=True,
        )

        # Recovery of an incomplete scan after a crash leaves the copy in quarantine and clears
        # the pending marker.
        recover_home = root / "home-recover"
        recover_paths = GatePaths(recover_home)
        recover_paths.ensure()
        depth_case = _case_by_id("json_depth")
        depth_payload = depth_case.payload
        depth_digest = hashlib.sha256(depth_payload).hexdigest()
        recover_drop = recover_paths.inbox / depth_case.name
        recover_drop.write_bytes(depth_payload)

        with patch.object(quarantine, "_relocate", side_effect=boom):
            try:
                quarantine.process_inbox_file(
                    recover_paths, recover_drop, rules_dir=rules, policy=ScanPolicy.default
                )
            except RuntimeError as exc:
                if "simulated crash" not in str(exc):
                    raise
            else:
                _fail("replay recovery: simulated crash did not fire")

        quarantine.drain_inbox(recover_paths, rules_dir=rules, policy=ScanPolicy.default)
        if _places(recover_home, depth_digest) != ["quarantine"]:
            _fail(
                "replay recovery: expected ['quarantine'], got "
                f"{_places(recover_home, depth_digest)}"
            )
        if _report_json(recover_home, depth_digest).get("verdict") != Verdict.incomplete.value:
            _fail("replay recovery: stored report is not incomplete")
        if recover_paths.pending_intake.exists():
            _fail("replay recovery: pending marker was not cleared")
        print("replay recovery: incomplete copy stayed in quarantine", flush=True)

        # Failed report write must prevent relocation into clean/ or blocked/.
        fail_report_home = root / "home-fail-report"
        fail_report_paths = GatePaths(fail_report_home)
        fail_report_paths.ensure()
        fail_drop = fail_report_paths.inbox / plain.name
        fail_drop.write_bytes(plain.payload)

        def no_space(*_args: object, **_kwargs: object) -> tuple[Path, Path]:
            raise OSError(errno.ENOSPC, "simulated disk full during report write")

        with patch.object(quarantine, "write_reports", side_effect=no_space):
            try:
                quarantine.process_inbox_file(
                    fail_report_paths, fail_drop, rules_dir=rules, policy=ScanPolicy.default
                )
            except OSError as exc:
                if exc.errno != errno.ENOSPC:
                    raise
            else:
                _fail("replay failed report write: simulated ENOSPC did not fire")

        if _places(fail_report_home, digest) != ["quarantine"]:
            _fail(
                "replay failed report write: expected ['quarantine'], got "
                f"{_places(fail_report_home, digest)}"
            )
        if not fail_report_paths.pending_intake.exists():
            _fail("replay failed report write: pending marker was cleared without a report")
        print("replay failed report write: copy stayed out of clean/", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Check Intake.tla with TLC and replay intake.")
    parser.add_argument(
        "--skip-download",
        action="store_true",
        help="Fail instead of downloading tla2tools.jar if not cached or set in TLA2TOOLS.",
    )
    args = parser.parse_args()

    verify_digest = not bool(os.environ.get("TLA2TOOLS"))
    jar = _ensure_jar(skip_download=args.skip_download)
    ok_out = _run_tlc(jar, "Intake.cfg", expect_ok=True, verify_digest=verify_digest)
    for line in ok_out.splitlines():
        if "states generated" in line or "No error has been found" in line:
            print(line.strip(), flush=True)
    _run_tlc(jar, "IntakeBroken.cfg", expect_ok=False, verify_digest=verify_digest)
    print("broken model: TLC found an invariant violation, as required", flush=True)
    _replay()
    print("INTAKE MODEL PASS", flush=True)


if __name__ == "__main__":
    main()
