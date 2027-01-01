"""Start, check, drive, and tear down one disposable yara-gate verification run.

From the repository root, with
V="uv run python .claude/skills/verify-yara-gate/scripts/verify_run.py":

    $V up [--demo] [--pages] [--watch [--watch-policy P]]
    $V doctor RUN
    $V fixture RUN CASE [--dest DIR] [--name NAME]
    $V cli RUN LABEL [--stdin FILE] -- YARA-GATE-ARGS...
    $V tree RUN LABEL
    $V down RUN

A run owns a scratch directory under the system temporary directory (a copy of
`rules/local` and `rules/rules.lock`, a gate home with an inbox, and the built Pages
artifact) and an evidence directory, `.verify/<run>/` in the checkout, which `.gitignore`
keeps out of commits. `down` stops only the processes this run started, after checking
each one's command line, and removes the scratch directory; the evidence stays.

No step downloads rules, reads `~/YaraGate`, or contacts a host other than 127.0.0.1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[4]
EVIDENCE_ROOT = REPO / ".verify"
DEMO_TITLE = "<title>yara-gate · Local scan workbench</title>"
PAGES_TITLE = "<title>yara-gate · Recorded demo</title>"
# Commands that fall back to the operator's ~/YaraGate when --home is missing.
HOME_COMMANDS = {"scan", "watch", "watch-inbox", "held", "rescan", "release", "hunt"}
_URL = re.compile(r"http://127\.0\.0\.1:(\d+)/")
_SERVING = re.compile(r"Serving HTTP on 127\.0\.0\.1 port (\d+)")


def _fail(message: str) -> None:
    raise SystemExit(f"verify_run: {message}")


def _yara_gate() -> Path:
    """The console script of the environment running this file: the checkout's `.venv`."""
    folder = Path(sys.executable).parent
    for name in ("yara-gate", "yara-gate.exe"):
        if (folder / name).is_file():
            return folder / name
    _fail(f"no yara-gate beside {sys.executable}; run `uv sync --frozen --group dev` first")
    raise AssertionError


def _git(*args: str) -> str:
    out = subprocess.run(  # noqa: S603 - fixed git arguments, no shell
        ["git", *args],  # noqa: S607 - git is resolved from PATH like any checkout tool
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    return out.stdout.strip()


def _tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _state_path(run: str) -> Path:
    return EVIDENCE_ROOT / run / "run.json"


def _load(run: str) -> dict[str, Any]:
    path = _state_path(run)
    if not path.is_file():
        known = sorted(p.name for p in EVIDENCE_ROOT.glob("*") if (p / "run.json").is_file())
        _fail(f"no run {run!r}; known runs: {', '.join(known) or 'none'}")
    state: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return state


def _save(state: dict[str, Any]) -> None:
    _state_path(state["run"]).write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _get(url: str, timeout: float = 5.0) -> tuple[int, dict[str, str], str]:
    if not url.startswith("http://127.0.0.1:"):
        _fail(f"refusing a non-loopback URL: {url}")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - loopback http only, checked above
            body = response.read().decode("utf-8", "replace")
            return response.status, dict(response.headers.items()), body
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8", "replace")


def _post_demo(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST /api/scan with the headers a same-origin browser sends."""
    if not url.startswith("http://127.0.0.1:"):
        _fail(f"refusing a non-loopback URL: {url}")
    origin = url.rstrip("/")
    body = json.dumps(payload).encode()
    request = urllib.request.Request(  # noqa: S310 - loopback http only, checked above
        origin + "/api/scan",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Origin": origin},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - loopback http only, checked above
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def _wait_for_port(log: Path, pattern: re.Pattern[str], proc: subprocess.Popen[bytes]) -> int:
    # HTTPServer.server_bind calls socket.getfqdn. On a host whose reverse lookup of
    # 127.0.0.1 takes tens of seconds, 30 s is shorter than a successful start.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = pattern.search(log.read_text(encoding="utf-8", errors="replace"))
        if found:
            return int(found.group(1))
        if proc.poll() is not None:
            _fail(f"process exited {proc.returncode} before it printed its port; see {log}")
        time.sleep(0.1)
    _stop_process(proc)
    _fail(f"no port printed within 60 s; see {log}")
    raise AssertionError


def _start(argv: list[str], log: Path) -> subprocess.Popen[bytes]:
    with log.open("wb") as handle:
        return subprocess.Popen(  # noqa: S603 - argv built here from fixed parts and run-owned paths
            argv,
            cwd=REPO,
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )


def _cmdline(pid: int) -> str:
    proc = Path(f"/proc/{pid}/cmdline")
    if proc.exists():
        return proc.read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    out = subprocess.run(  # noqa: S603 - fixed ps arguments, numeric pid
        ["ps", "-o", "command=", "-p", str(pid)],  # noqa: S607 - ps from PATH on macOS
        capture_output=True,
        text=True,
        check=False,
    )
    return out.stdout.strip()


def _ours(entry: dict[str, Any]) -> bool:
    """True when the pid is alive and still runs the command this run started."""
    line = _cmdline(int(entry["pid"]))
    return bool(line) and all(token in line for token in entry["tokens"])


def cmd_up(args: argparse.Namespace) -> None:
    run = datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    evidence = EVIDENCE_ROOT / run
    evidence.mkdir(parents=True)
    (evidence / "transcripts").mkdir()
    scratch = Path(tempfile.mkdtemp(prefix=f"yara-gate-verify-{run}-"))
    rules = scratch / "rules"
    shutil.copytree(REPO / "rules" / "local", rules / "local")
    shutil.copy2(REPO / "rules" / "rules.lock", rules / "rules.lock")
    home = scratch / "home"
    (home / "inbox").mkdir(parents=True)
    dirty = _git("status", "--porcelain", "--", "src", "rules/local", "pyproject.toml", "uv.lock")
    state: dict[str, Any] = {
        "run": run,
        "started_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "revision": _git("rev-parse", "HEAD"),
        "scanner_dirty": bool(dirty),
        "yara_gate": str(_yara_gate()),
        "tool_version": subprocess.run(  # noqa: S603 - the run's own console script
            [str(_yara_gate()), "--version"], capture_output=True, text=True, check=False
        ).stdout.strip(),
        "scratch": str(scratch),
        "rules": str(rules),
        "rules_digest": _tree_digest(rules),
        "home": str(home),
        "inbox": str(home / "inbox"),
        "evidence": str(evidence),
        "processes": {},
    }
    _save(state)
    if args.demo:
        log = evidence / "demo.log"
        argv = [str(_yara_gate()), "demo", "--port", "0", "--rules", str(rules)]
        proc = _start(argv, log)
        state["processes"]["demo"] = {
            "pid": proc.pid,
            "url": "",
            "tokens": ["demo", str(rules)],
        }
        _save(state)
        port = _wait_for_port(log, _URL, proc)
        state["processes"]["demo"]["url"] = f"http://127.0.0.1:{port}/"
        _save(state)
    if args.pages:
        site = scratch / "pages"
        site.mkdir()
        built = subprocess.run(  # noqa: S603 - the checkout's own builder, run-owned output
            [sys.executable, "scripts/build_pages.py", "--output", str(site / "yara-gate")],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        (evidence / "pages-build.log").write_text(built.stdout + built.stderr, encoding="utf-8")
        if built.returncode != 0:
            _fail(f"build_pages.py exited {built.returncode}; see {evidence / 'pages-build.log'}")
        log = evidence / "pages-server.log"
        argv = [sys.executable, "-u", "-m", "http.server", "0", "--bind", "127.0.0.1"]
        proc = _start([*argv, "--directory", str(site)], log)
        state["processes"]["pages"] = {
            "pid": proc.pid,
            "url": "",
            "tokens": ["http.server", str(site)],
        }
        _save(state)
        port = _wait_for_port(log, _SERVING, proc)
        state["processes"]["pages"]["url"] = f"http://127.0.0.1:{port}/yara-gate/"
        _save(state)
    if args.watch:
        log = evidence / "watch.log"
        argv = [str(_yara_gate()), "watch", "--home", str(home), "--rules", str(rules)]
        proc = _start([*argv, "--policy", args.watch_policy], log)
        state["processes"]["watch"] = {
            "pid": proc.pid,
            "tokens": ["watch", str(home)],
            "stop": "SIGINT",
        }
        _save(state)
        # Ready means it moves a file: drop an inert note and wait for it to leave the inbox.
        probe = home / "inbox" / "_ready-probe.txt"
        probe.write_bytes(b"Meeting moved to 3pm.\n")
        deadline = time.monotonic() + 30
        while probe.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        if probe.exists():
            _stop_process(proc)
            _fail(f"watcher did not take the ready probe within 30 s; see {log}")
    problems = _doctor(state)
    for key, value in (
        ("run", run),
        ("revision", state["revision"][:12] + (" (scanner files dirty)" if dirty else "")),
        ("rules", state["rules"]),
        ("home", state["home"]),
        ("evidence", state["evidence"]),
    ):
        print(f"{key}: {value}")
    for name, entry in state["processes"].items():
        print(f"{name}: {entry.get('url', state['home'])} (pid {entry['pid']})")
    if problems:
        print(f"NOT READY: {len(problems)} problem(s) above; run `down {run}` after reading them")
        raise SystemExit(1)
    print("READY")


def _doctor(state: dict[str, Any]) -> list[str]:
    problems: list[str] = []

    def check(ok: bool, label: str) -> None:
        print(("ok    " if ok else "FAIL  ") + label)
        if not ok:
            problems.append(label)

    check(Path(state["rules"]).is_dir(), f"rules copy present at {state['rules']}")
    if Path(state["rules"]).is_dir():
        same = _tree_digest(Path(state["rules"])) == state["rules_digest"]
        check(same, "rules copy unchanged since launch (a scan must not modify it)")
    head = _git("rev-parse", "HEAD")
    check(head == state["revision"], f"HEAD {head[:12]} is the revision launched")
    demo = state["processes"].get("demo")
    if demo:
        alive = _ours(demo)
        check(alive, f"demo pid {demo['pid']} alive and is this run's demo")
        if not str(demo.get("url", "")).startswith("http://127.0.0.1:"):
            check(False, "demo URL missing; the server did not finish starting")
        elif alive:
            try:
                status, headers, body = _get(demo["url"])
                check(
                    status == 200 and DEMO_TITLE in body,
                    f"GET {demo['url']} serves the workbench",
                )
                csp = headers.get("Content-Security-Policy", "")
                check("script-src 'nonce-" in csp, "workbench CSP present with a script nonce")
                code, data = _post_demo(demo["url"], {"sample": "plain", "policy": "agent-ingest"})
                ready = (
                    code == 200 and data.get("verdict") == "clean" and data.get("compiled_rules")
                )
                check(bool(ready), f"POST /api/scan sample=plain -> {code} {data.get('verdict')}")
                if ready:
                    print(
                        f"      compiled_rules={data['compiled_rules']} "
                        f"engine={data['engine_version']}"
                    )
            except (urllib.error.URLError, OSError) as exc:
                check(False, f"demo HTTP check failed: {exc}")
    watcher = state["processes"].get("watch")
    if watcher:
        check(_ours(watcher), f"watcher pid {watcher['pid']} alive and is this run's watcher")
        lock = Path(state["home"]) / ".watch.lock"
        check(lock.exists(), f"watch lock present at {lock}")
    pages = state["processes"].get("pages")
    if pages:
        alive = _ours(pages)
        check(alive, f"pages server pid {pages['pid']} alive and is this run's server")
        if not str(pages.get("url", "")).startswith("http://127.0.0.1:"):
            check(False, "pages URL missing; the server did not finish starting")
        elif alive:
            try:
                status, _, body = _get(pages["url"])
                check(
                    status == 200 and PAGES_TITLE in body, f"GET {pages['url']} serves the replay"
                )
                for asset in ("app.mjs", "style.css", "recordings.mjs"):
                    code, _, _ = _get(pages["url"] + asset)
                    check(code == 200, f"GET {asset} -> {code}")
            except (urllib.error.URLError, OSError) as exc:
                check(False, f"pages HTTP check failed: {exc}")
    return problems


def cmd_doctor(args: argparse.Namespace) -> None:
    state = _load(args.run)
    if state.get("down"):
        _fail(f"run {args.run} was torn down at {state['down']}")
    problems = _doctor(state)
    if problems:
        raise SystemExit(1)
    print("HEALTHY")


def cmd_fixture(args: argparse.Namespace) -> None:
    from yara_gate import showcase

    state = _load(args.run)
    cases = {case.id: case for case in showcase.CASES}
    if args.case not in cases:
        _fail(f"unknown case {args.case!r}; `python -c` over showcase.CASES lists ids")
    case = cases[args.case]
    if case.broken:
        _fail(f"{args.case} needs a broken rules tree; the recorder alone scans it")
    dest = Path(args.dest) if args.dest else Path(state["inbox"])
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / (args.name or case.name)
    if target.exists():
        _fail(f"{target} exists; pass --name to write another copy")
    target.write_bytes(case.payload)
    print(target)
    expected = dict(zip(showcase.POLICIES, case.expected, strict=True))
    print("expected: " + ", ".join(f"{k}={v}" for k, v in expected.items()))


def cmd_cli(args: argparse.Namespace) -> None:
    state = _load(args.run)
    fields = {k: state[k] for k in ("rules", "home", "inbox", "evidence")}
    argv = []
    for part in args.argv:
        for key, value in fields.items():
            part = part.replace("{" + key + "}", value)
        argv.append(part)
    if not argv:
        _fail("give the yara-gate arguments after --")
    if argv[0] in HOME_COMMANDS and "--home" not in argv:
        _fail(f"`{argv[0]}` without --home would use ~/YaraGate; add --home {{home}}")
    writer = "hunt" if argv[0] == "hunt" else " ".join(argv[:2])
    if writer in {"hunt", "rules promote"} and "--rules" not in argv:
        _fail(f"`{writer}` without --rules would write to the default rules tree")
    if argv[0] in {"setup", "install-agent"} or argv[:2] in (
        ["rules", "install"],
        ["rules", "update"],
    ):
        _fail(f"`{' '.join(argv[:2])}` downloads or installs; it is outside a verification run")
    stdin = Path(args.stdin).read_bytes() if args.stdin else None
    started = time.monotonic()
    done = subprocess.run(  # noqa: S603 - the checkout's console script, caller's arguments
        [state["yara_gate"], *argv],
        cwd=REPO,
        input=stdin,
        capture_output=True,
        check=False,
    )
    seconds = time.monotonic() - started
    stdout = done.stdout.decode("utf-8", "replace")
    stderr = done.stderr.decode("utf-8", "replace")
    record = (
        f"$ yara-gate {' '.join(argv)}"
        + (f" < {args.stdin}" if args.stdin else "")
        + f"\n# exit {done.returncode} in {seconds:.2f} s\n"
        + f"--- stdout\n{stdout}--- stderr\n{stderr}"
    )
    path = Path(state["evidence"]) / "transcripts" / f"{args.label}.txt"
    path.write_text(record, encoding="utf-8")
    print(record, end="" if record.endswith("\n") else "\n")
    print(f"# saved {path}")
    raise SystemExit(done.returncode)


def cmd_tree(args: argparse.Namespace) -> None:
    state = _load(args.run)
    home = Path(state["home"])
    lines = [f"# gate home {home}"]
    for path in sorted(p for p in home.rglob("*") if p.is_file()):
        rel = path.relative_to(home).as_posix()
        lines.append(f"{rel}\t{path.stat().st_size}")
    text = "\n".join(lines) + "\n"
    out = Path(state["evidence"]) / "transcripts" / f"{args.label}.tree.txt"
    out.write_text(text, encoding="utf-8")
    print(text, end="")
    print(f"# saved {out}")


def cmd_down(args: argparse.Namespace) -> None:
    state = _load(args.run)
    for name, entry in state["processes"].items():
        pid = int(entry["pid"])
        if not _ours(entry):
            print(f"{name}: pid {pid} is gone or runs something else; not signalled")
            continue
        # The watcher exits 0 on an interrupt, the way an operator stops it.
        os.kill(pid, signal.SIGINT if entry.get("stop") == "SIGINT" else signal.SIGTERM)
        for _ in range(50):
            if not _ours(entry):
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
            print(f"{name}: pid {pid} ignored the stop signal; killed")
        print(f"{name}: stopped pid {pid}")
    scratch = Path(state["scratch"])
    if scratch.is_dir() and scratch.name.startswith("yara-gate-verify-"):
        shutil.rmtree(scratch)
        print(f"removed scratch {scratch}")
    state["down"] = datetime.now(UTC).isoformat(timespec="seconds")
    _save(state)
    evidence = Path(state["evidence"])
    print(f"evidence kept at {evidence}:")
    for path in sorted(p for p in evidence.rglob("*") if p.is_file()):
        print(f"  {path.relative_to(evidence).as_posix()}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("up", help="create a run; optionally start the demo and Pages preview")
    up.add_argument("--demo", action="store_true", help="start `yara-gate demo` on loopback")
    up.add_argument("--pages", action="store_true", help="build and serve the Pages artifact")
    up.add_argument("--watch", action="store_true", help="start `yara-gate watch` on the home")
    up.add_argument("--watch-policy", default="default", help="policy for --watch")
    up.set_defaults(func=cmd_up)
    doctor = sub.add_parser("doctor", help="read-only health check of a run")
    doctor.add_argument("run")
    doctor.set_defaults(func=cmd_doctor)
    fixture = sub.add_parser("fixture", help="write one showcase case's inert bytes")
    fixture.add_argument("run")
    fixture.add_argument("case", help="a showcase.CASES id, such as advisory or plain")
    fixture.add_argument("--dest", help="directory to write into (default: the run's inbox)")
    fixture.add_argument("--name", help="file name (default: the case's own name)")
    fixture.set_defaults(func=cmd_fixture)
    cli = sub.add_parser("cli", help="run yara-gate and save a transcript")
    cli.add_argument("run")
    cli.add_argument("label", help="transcript name under transcripts/")
    cli.add_argument("--stdin", help="file whose bytes go to the command's stdin")
    cli.set_defaults(func=cmd_cli)
    tree = sub.add_parser("tree", help="list the gate home's files and save the listing")
    tree.add_argument("run")
    tree.add_argument("label")
    tree.set_defaults(func=cmd_tree)
    down = sub.add_parser("down", help="stop this run's processes and remove its scratch")
    down.add_argument("run")
    down.set_defaults(func=cmd_down)
    # Everything after the first `--` belongs to yara-gate, so `cli` options may come anywhere
    # before it without being taken for yara-gate arguments.
    argv = sys.argv[1:]
    rest: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, rest = argv[:cut], argv[cut + 1 :]
    args = parser.parse_args(argv)
    args.argv = rest
    args.func(args)


if __name__ == "__main__":
    main()
