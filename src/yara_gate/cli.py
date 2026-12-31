"""Command line for yara-gate. Unhandled errors exit 2."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import sys
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, NoReturn

import typer

from yara_gate import __version__
from yara_gate.models import ScanPolicy, ScanResult, Verdict, exit_code

if TYPE_CHECKING:
    from collections.abc import Callable

    from yara_gate.quarantine import GatePaths
    from yara_gate.rules import RulesLock

# The scanner, rule loader, reports, and selftest are imported inside the command that needs
# them, so --version, rules, demo, and install-agent start without compiling anything. The
# three wrappers keep the names tests patch on this module.


def run_selftest() -> int:
    from yara_gate import selftest

    return selftest.run_selftest()


def install_packs(root: Path) -> RulesLock:
    from yara_gate import rules

    return rules.install_packs(root)


def update_packs(root: Path) -> RulesLock:
    from yara_gate import rules

    return rules.update_packs(root)


app = typer.Typer(add_completion=False, no_args_is_help=True)
rules_app = typer.Typer(add_completion=False, no_args_is_help=True)
app.add_typer(rules_app, name="rules")


def _version(value: bool) -> None:
    if value:
        typer.echo(f"yara-gate {__version__}")
        raise typer.Exit()


def _path(value: str) -> Path:
    """A path option's value. ``Path("")`` is the working directory, so an empty one is refused:
    an unset shell variable must not make the current folder a gate home or a rules tree."""
    if not value:
        raise typer.BadParameter("empty path")
    return Path(value)


@app.callback()
def main(
    _version_flag: bool = typer.Option(
        False,
        "--version",
        callback=_version,
        is_eager=True,
        help="Print the version and exit.",
    ),
) -> None:
    """Pause on untrusted files, scan them, and fail closed."""


@app.command()
def scan(
    # Strings, not Paths: Path("./-") normalizes to "-" and would read stdin.
    paths: list[str] | None = typer.Argument(None, metavar="PATH..."),
    home: Path | None = typer.Option(
        None, "--home", help="Gate root (defaults to ~/YaraGate).", parser=_path
    ),
    timeout_s: int = typer.Option(30, "--timeout", help="Seconds for one file."),
    rules: Path | None = typer.Option(None, "--rules", help="Rules directory.", parser=_path),
    policy: ScanPolicy = typer.Option(
        ScanPolicy.default,
        "--policy",
        help=(
            "agent-ingest blocks advisory and note findings; agent-document blocks advisory only; "
            "agent-strict blocks what agent-ingest does and any reader coverage gap."
        ),
    ),
    follow_symlinks: bool = typer.Option(
        False,
        "--follow-symlinks",
        help="Scan a symlink target outside the inbox. Inbox links are never followed.",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Emit one JSON report per file to stdout (JSON Lines)."
    ),
    name: str = typer.Option(
        "stdin",
        "--name",
        help="With PATH '-', the logical file name of stdin. Its suffix drives type checks.",
    ),
    paths_from: str | None = typer.Option(
        None,
        "--paths-from",
        metavar="FILE",
        help="Read more paths from FILE, one per line, or from stdin with '-'.",
    ),
    null: bool = typer.Option(
        False, "--null", help="With --paths-from, paths are NUL-separated, not line-separated."
    ),
) -> None:
    """Scan files or folders, or '-' for stdin. Inbox paths are quarantined. Others stay put.

    Several paths are scanned in order, each exactly as a single path is. The exit code is
    the worst one seen (incomplete 2, then block 1); a missing path does not stop the rest.
    """
    from yara_gate.quarantine import GatePaths, default_home

    gate = GatePaths(home) if home is not None else default_home()
    _setup_hint(rules)
    try:
        targets = _targets(paths or [], paths_from, null)
        if targets == ["-"]:
            code = _scan_stdin(gate, name, timeout_s, rules, policy, json_output)
        else:
            if "-" in targets:
                raise ValueError("'-' must be the only PATH")
            code = 0
            for target in targets:
                if not target:
                    # Path("") is the working directory, which an empty argument never names.
                    typer.echo("incomplete: empty path", err=True)
                    code = 2
                    continue
                code = max(
                    code,
                    _scan_path(
                        Path(target),
                        gate,
                        timeout_s,
                        rules,
                        policy,
                        follow_symlinks,
                        json_output,
                        use_releases=home is not None,
                    ),
                )
    except typer.Exit:
        raise
    except ValueError as exc:
        typer.echo(f"incomplete: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=code)


def _targets(paths: list[str], paths_from: str | None, null: bool) -> list[str]:
    """The positional paths, then the listed ones, in order, with exact duplicates dropped."""
    found = list(paths)
    if paths_from is not None:
        raw = sys.stdin.buffer.read() if paths_from == "-" else Path(paths_from).read_bytes()
        separator = b"\0" if null else b"\n"
        for item in raw.split(separator):
            text = os.fsdecode(item if null else item.rstrip(b"\r"))
            if text:
                found.append(text)
    if not found and paths_from is None:
        raise ValueError("no paths given")
    # A listed "-" would scan whatever is left of stdin, possibly the list itself. Refuse it.
    if paths_from is not None and "-" in found:
        raise ValueError("'-' cannot appear in a path list")
    # An empty list scans nothing and exits 0, like an empty directory. A set keeps the
    # duplicate check linear for a long find -print0 list; the list keeps the order.
    seen: set[str] = set()
    distinct: list[str] = []
    for item in found:
        if item not in seen:
            seen.add(item)
            distinct.append(item)
    return distinct


@app.command()
def rescan(
    home: Path = typer.Option(
        ..., "--home", help="Gate home whose clean copies are revalidated.", parser=_path
    ),
    rules: Path | None = typer.Option(None, "--rules", help="Rules directory.", parser=_path),
    policy: ScanPolicy = typer.Option(ScanPolicy.default, "--policy"),
    timeout_s: int = typer.Option(30, "--timeout", help="Seconds for one file."),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Scan and preview; do not write reports or move copies."
    ),
) -> None:
    """Recheck stale or advisory clean copies; withdraw new holds. Stop watch first."""
    from yara_gate.quarantine import GatePaths
    from yara_gate.report import compact_report
    from yara_gate.rescan import rescan_clean

    counts = {"rescanned": 0, "unchanged": 0, "newly_held": 0, "newly_incomplete": 0}
    code = 0
    try:
        for result in rescan_clean(
            GatePaths(home), rules_dir=rules, timeout_s=timeout_s, policy=policy, dry_run=dry_run
        ):
            if result is None:
                counts["unchanged"] += 1
                continue
            counts["rescanned"] += 1
            code = max(code, exit_code(result))
            if result.verdict is Verdict.block:
                counts["newly_held"] += 1
            elif result.verdict is Verdict.incomplete:
                counts["newly_incomplete"] += 1
            else:
                counts["unchanged"] += 1
            _print_line(json.dumps({"dry_run": dry_run, **compact_report(result)}))
    except _OutputLost as exc:
        # The copies after this one are unvalidated, as after any other error.
        raise typer.Exit(2) from exc
    except Exception as exc:
        if str(exc).endswith("local rule compile failed"):
            _echo_local_failures("local rule compile failed")
        typer.echo(
            f"incomplete: {_incomplete_text(exc)}; remaining copies are unvalidated", err=True
        )
        code = 2
    try:
        _print_line(json.dumps({"dry_run": dry_run, **counts, "exit_code": code}))
    except _OutputLost as exc:
        raise typer.Exit(2) from exc
    raise typer.Exit(code)


@app.command()
def held(
    home: Path = typer.Option(
        ..., "--home", help="Gate home whose held entries are listed.", parser=_path
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit the versioned held-item index."),
    since: str | None = typer.Option(
        None, "--since", help="Report age limit, for example 7d or 24h."
    ),
) -> None:
    """List present holds from metadata and reports, without opening held bytes."""
    from yara_gate.held import held_items, since_seconds
    from yara_gate.quarantine import GatePaths

    try:
        items = held_items(
            GatePaths(home.expanduser()),
            since=since_seconds(since) if since is not None else None,
        )
    except (OSError, ValueError) as exc:
        typer.echo(f"held index unavailable: {_incomplete_text(exc)}", err=True)
        raise typer.Exit(2) from exc
    try:
        if json_output:
            _print_line(json.dumps({"schema_version": 1, "items": items}, ensure_ascii=True))
        elif not items:
            _print_line("No held items.")
        else:
            for item in items:
                # JSON quoting prevents file names and report text from controlling the terminal.
                _print_line(json.dumps(item, ensure_ascii=True))
    except _OutputLost as exc:
        raise typer.Exit(2) from exc


@app.command()
def replay(
    capture: str = typer.Argument(
        ..., metavar="CAPTURE", help="JSON Lines capture of model input, or '-' for stdin."
    ),
    rules: Path | None = typer.Option(None, "--rules", help="Rules directory.", parser=_path),
    policy: ScanPolicy = typer.Option(
        ScanPolicy.agent_ingest, "--policy", help="Policy for an item that names none."
    ),
    timeout_s: int = typer.Option(30, "--timeout", min=1, max=86400, help="Seconds for one item."),
    no_timings: bool = typer.Option(
        False, "--no-timings", help="Leave seconds out, so two runs print the same bytes."
    ),
    require_complete: bool = typer.Option(
        False,
        "--require-complete",
        help="Exit 2 unless a nonempty capture completes under one scanner identity.",
    ),
) -> None:
    """Scan captured model input and print what the gate would decide. Observe only.

    One JSON envelope per captured item, then a summary. Nothing is admitted, held, or
    moved, and no report is written. By default, exit 0 when every item got a gate record
    and 2 when one did not. With --require-complete, exit 2 for an unusable evaluation run.
    """
    from yara_gate.replay import FAILED, TRUNCATED, Tally, replay_capture

    tally = Tally()
    try:
        with _capture_input(capture) as handle:
            for envelope in replay_capture(
                handle,
                policy=policy,
                rules_dir=rules,
                timeout_s=timeout_s,
                timings=not no_timings,
            ):
                tally.add(envelope)
                _print_record(envelope)
        _print_record(tally.result())
    except _OutputLost as exc:
        raise typer.Exit(code=2) from exc
    except OSError as exc:
        typer.echo(f"incomplete: capture unreadable ({exc.__class__.__name__})", err=True)
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        # Replay exits 0 or 2, never 1: an error it did not expect is still no answer.
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        raise typer.Exit(code=2) from exc
    failed = tally.status[FAILED]
    truncated = tally.status[TRUNCATED]
    identities = len(tally.identities)
    if require_complete and (not tally.items or failed or truncated or identities != 1):
        typer.echo(
            f"replay incomplete: items={tally.items} failed={failed} "
            f"truncated={truncated} identities={identities}",
            err=True,
        )
        raise typer.Exit(code=2)
    raise typer.Exit(code=2 if failed else 0)


class _OutputLost(Exception):
    """Standard output stopped taking records: its reader went away, or its device refused."""


def _print_record(record: dict[str, Any]) -> None:
    """Print one JSON Lines record. ASCII output: a captured identifier cannot control the
    terminal. A record that cannot be written leaves the run without an answer, exit 2."""
    _print_line(json.dumps(record, separators=(",", ":"), ensure_ascii=True))


def _print_line(line: str) -> None:
    """Print one line of a command's answer, or raise ``_OutputLost`` when it cannot."""
    try:
        typer.echo(line)
    except BrokenPipeError as exc:
        # The reader of stdout went away; that is not a fault in the capture.
        raise _OutputLost from exc
    except OSError as exc:
        typer.echo(f"incomplete: output unwritable ({exc.__class__.__name__})", err=True)
        raise _OutputLost from exc


def _printable(text: str) -> str:
    """``text`` as one terminal line that controls nothing.

    Every control, format, private-use, unassigned, and unpaired-surrogate character is written
    as its backslash escape, so a file name cannot move the cursor, set the window title, start
    a second line, or reorder what is shown. Other text is unchanged, a backslash included, so
    the line is for reading: a name that holds the six characters ``\\x1b[0`` prints the same.
    """
    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char).startswith("C")
        else char
        for char in text
    )


def _capture_input(capture: str) -> BinaryIO:
    """The named capture file, or standard input for ``-``. A closed stdin is unreadable."""
    if capture != "-":
        return Path(capture).open("rb")
    if sys.stdin is None:
        # Python sets sys.stdin to None when the process starts with descriptor 0 closed.
        raise OSError(errno.EBADF, "standard input is closed")
    return sys.stdin.buffer


@app.command()
def conform(
    agreement: str | None = typer.Option(
        None,
        "--agreement",
        metavar="CAPTURE",
        help="JSON Lines capture of your reader's text for each fixture, or '-' for stdin.",
    ),
    export: Path | None = typer.Option(
        None,
        "--export",
        metavar="DIR",
        help="Write the fixtures to an empty directory and stop.",
        parser=_path,
    ),
    policy: ScanPolicy = typer.Option(
        ScanPolicy.agent_document, "--policy", help="Policy for a capture line that names none."
    ),
    rules: Path | None = typer.Option(
        None, "--rules", help="Installed rules tree for the section that never gates.", parser=_path
    ),
    timeout_s: int = typer.Option(
        30, "--timeout", min=1, max=86400, help="Seconds for one capture line."
    ),
) -> None:
    """Check this install against the packaged fixtures and expected verdicts.

    Exit 0 when every fixture has its recorded verdict and exit code under every policy
    with the bundled rules, 1 when one changed, and 2 when the kit could not run. A changed
    rule id or view is printed and does not fail. Installed vendor rules are compared in a
    section of their own that never changes the exit code.
    """
    from yara_gate import conform as kit

    try:
        if export is not None:
            typer.echo(f"exported {kit.export(export)} fixtures", err=True)
            return
        handle = None if agreement is None else _capture_input(agreement)
        try:
            code = 0
            for record in kit.run(handle, rules=rules, policy=policy, timeout_s=timeout_s):
                _print_record(record)
                if record["record"] == "summary":
                    code = {"pass": 0, "fail": 1}.get(record["result"], 2)
                    typer.echo(kit.headline(record), err=True)
        finally:
            # Standard input is left open; a capture file this command opened is closed.
            if handle is not None and agreement != "-":
                handle.close()
    except kit.KitError as exc:
        typer.echo(f"incomplete: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except (_OutputLost, BrokenPipeError) as exc:
        raise typer.Exit(code=2) from exc
    except OSError as exc:
        typer.echo(f"incomplete: capture unreadable ({exc.__class__.__name__})", err=True)
        raise typer.Exit(code=2) from exc
    except Exception as exc:
        # Exit 1 says a fixture changed. An error the kit did not expect is not that: exit 2.
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=code)


@app.command()
def release(
    sha256: str = typer.Argument(..., metavar="SHA256"),
    home: Path = typer.Option(
        ..., "--home", help="The gate home that holds the reviewed report.", parser=_path
    ),
    reason: str = typer.Option(
        ..., "--reason", help="Record why you accept the reviewed findings."
    ),
    path: Path | None = typer.Option(
        None, "--path", help="Approve an in-place scan of this file.", parser=_path
    ),
    rules: Path | None = typer.Option(
        None, "--rules", help="Rules directory used for review.", parser=_path
    ),
    timeout_s: int = typer.Option(30, "--timeout", help="Seconds for the fresh scan."),
    non_interactive: bool = typer.Option(
        False, "--non-interactive", help="Allow a reviewed release without a terminal."
    ),
) -> None:
    """Release an exact agent-document policy hold after human review."""
    from yara_gate.quarantine import GatePaths, IntakeRejected, release_file
    from yara_gate.release import AuditLogError

    try:
        # Python sets sys.stdin to None when descriptor 0 is closed at start: not a terminal.
        if not non_interactive and (sys.stdin is None or not sys.stdin.isatty()):
            raise ValueError("release requires a terminal or --non-interactive")
        result, head = release_file(
            GatePaths(home),
            sha256.lower(),
            path,
            reason=reason,
            timeout_s=timeout_s,
            rules_dir=rules,
        )
    except (AuditLogError, IntakeRejected, OSError, ValueError) as exc:
        typer.echo(f"release refused: {exc}", err=True)
        raise typer.Exit(2) from exc
    try:
        _print_line(
            f"released {result.sha256} under ruleset {result.ruleset_sha256}; audit head {head}"
        )
    except _OutputLost as exc:
        # The release and its audit entry are written; only this confirmation was lost.
        raise typer.Exit(2) from exc


@app.command()
def watch_inbox(
    home: Path = typer.Option(Path.home() / "YaraGate", "--home", help="Gate root.", parser=_path),
    timeout_s: int = typer.Option(30, "--timeout"),
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
    policy: ScanPolicy = typer.Option(ScanPolicy.default, "--policy"),
) -> None:
    """Watch inbox entries, including dotfiles. Hold directories and incomplete scans."""
    from yara_gate.quarantine import GatePaths, watch

    try:
        watch(GatePaths(home), rules_dir=rules, timeout_s=timeout_s, policy=policy)
    except KeyboardInterrupt:
        raise typer.Exit(code=0) from None
    except Exception as exc:
        typer.echo(f"incomplete: {_incomplete_text(exc)}", err=True)
        raise typer.Exit(code=2) from exc


@app.command()
def demo(
    port: int = typer.Option(0, "--port", help="Loopback port. 0 picks a free port."),
    rules: Path | None = typer.Option(None, "--rules", help="Rules directory.", parser=_path),
) -> None:
    """Serve a loopback page that scans samples without moving them."""
    from yara_gate.demo import serve_demo

    try:
        serve_demo(port, rules)
    except KeyboardInterrupt:
        raise typer.Exit(code=0) from None
    except Exception as exc:
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        raise typer.Exit(code=2) from exc


@app.command("install-agent")
def install_agent(
    dest: Path = typer.Option(..., "--dest", help="Where to write the plist.", parser=_path),
    home: Path = typer.Option(Path.home() / "YaraGate", "--home", help="Gate root.", parser=_path),
) -> None:
    """Write a launchd plist for watch. This command does not load the agent."""
    from yara_gate.launchd import write_launch_agent

    try:
        path = write_launch_agent(dest, home=home)
    except Exception as exc:
        typer.echo(f"incomplete: {_incomplete_text(exc)}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(path)


@app.command()
def selftest() -> None:
    """Run the fixture matrix. Exit 0 only when every verdict matches."""
    try:
        code = run_selftest()
    except Exception as exc:
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        raise typer.Exit(code=2) from exc
    raise typer.Exit(code=code)


@app.command()
def hunt(
    confirmed: str = typer.Option(..., "--confirmed", help="sha256 of a file in blocked/."),
    reason: str = typer.Option(..., "--reason", help="Why this file is confirmed bad."),
    scope: Path = typer.Option(
        ..., "--scope", help="Directory to search for variants.", parser=_path
    ),
    home: Path = typer.Option(Path.home() / "YaraGate", "--home", parser=_path),
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
    confirmed_by: str = typer.Option(
        "operator",
        "--confirmed-by",
        help="Label stored on the candidate. Defaults to operator.",
    ),
) -> None:
    """Write a candidate rule from a confirmed file. Candidates do not block."""
    from yara_gate.hunt import hunt as build_hunt
    from yara_gate.quarantine import GatePaths

    try:
        rule_path, hits = build_hunt(
            GatePaths(home),
            confirmed,
            reason,
            scope,
            rules_dir=rules,
            confirmed_by=confirmed_by,
        )
    except Exception as exc:
        typer.echo(f"incomplete: {_incomplete_text(exc)}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"candidate {rule_path.name} hits={len(hits)}")
    for hit in hits:
        # A hit is a file someone else named, found beside a confirmed bad file.
        typer.echo(_printable(str(hit)))


@rules_app.command("install")
def rules_install(
    allow_network: bool = typer.Option(False, "--allow-network", help="Permit this download."),
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
) -> None:
    """Install the packs named in rules.lock. Refuses to run without --allow-network."""
    from yara_gate.rules import default_rules_dir

    if not allow_network:
        typer.echo("refusing: pass --allow-network", err=True)
        raise typer.Exit(code=2)
    _download_and_report(rules or default_rules_dir(), install_packs)


@rules_app.command("update")
def rules_update(
    allow_network: bool = typer.Option(False, "--allow-network", help="Permit this download."),
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
) -> None:
    """Download pinned vendor packs. Refuses to run without --allow-network."""
    from yara_gate.rules import default_rules_dir

    if not allow_network:
        typer.echo("refusing: pass --allow-network", err=True)
        raise typer.Exit(code=2)
    _download_and_report(rules or default_rules_dir(), update_packs)


def _download_and_report(root: Path, download: Callable[[Path], RulesLock]) -> None:
    """Run one pack download, compile the tree it left, and print what it holds.

    ``rules install``, ``rules update``, and ``setup`` all end here, so they report alike and exit
    2 alike: on a download or compile error, and when a local rule file fails.
    """
    from yara_gate.rules import compile_sources

    try:
        lock = download(root)
        _rules, skipped, error, compiled, skip_count = compile_sources(root)
    except Exception as exc:
        _echo_incomplete(exc)
    for pack in lock.packs:
        typer.echo(f"{pack.name} pin={pack.pin} sha256={pack.sha256}")
    _echo_shadows(skipped)
    _echo_unguarded()
    typer.echo(f"compiled_rules={compiled} skipped_rules={skip_count}")
    if error:
        _echo_local_failures(error)
        typer.echo(error, err=True)
        raise typer.Exit(code=2)


@app.command()
def setup(
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
    force: bool = typer.Option(False, "--force", help="Download again even when installed."),
) -> None:
    """Run once: download the vendor packs pinned in rules.lock. Scans stay offline after.

    Running this command is the consent to use the network. It shares ``rules install``'s path:
    locked URLs only, sha256 per pack, and a swap only after the staged rules compile. With the
    recorded vendor files present it does not touch the network unless ``--force`` is given.
    """
    from yara_gate.rules import default_rules_dir

    root = rules or default_rules_dir()
    if not force and _vendor_installed(root):
        typer.echo(f"already set up: {root / 'vendor'} (pass --force to download again)")
        return
    typer.echo("downloading the vendor packs pinned in rules.lock")
    _download_and_report(root, install_packs)
    typer.echo("set up: scans now use bundled and vendor rules and stay offline")


def _setup_hint(rules: Path | None) -> None:
    """On a terminal, say once per scan that the vendor packs are not installed yet.

    The scan itself never downloads. Pipes, hooks, and --json callers see no extra output.
    """
    if sys.stderr is None or not sys.stderr.isatty():
        return
    from yara_gate.rules import default_rules_dir, lock_for_install

    root = rules or default_rules_dir()
    try:
        # The same lock setup would use: an installed root has none until its first install.
        if not lock_for_install(root).packs or _vendor_installed(root):
            return
    except (OSError, ValueError):
        return
    typer.echo("note: vendor packs not installed; run 'yara-gate setup' once", err=True)


def _vendor_installed(root: Path) -> bool:
    """True when the lock records a vendor inventory and every recorded file is present."""
    from yara_gate.rules import installed_inventory

    try:
        installed = installed_inventory(root)
    except (OSError, ValueError):
        return False
    if not installed:
        return False
    vendor = root / "vendor"
    return all((vendor / name).is_file() for name in installed)


@rules_app.command("promote")
def rules_promote(
    rule_id: str = typer.Argument(..., help="Hunt id, with or without the hunt_ prefix."),
    rules: Path | None = typer.Option(None, "--rules", parser=_path),
) -> None:
    """Let a candidate rule block on later scans."""
    from yara_gate.rules import promote

    try:
        path = promote(rule_id, rules)
    except Exception as exc:
        typer.echo(f"incomplete: {_incomplete_text(exc)}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"promoted {path.name}")


def _incomplete_text(exc: Exception) -> str:
    """The message for an error yara-gate raised on purpose; the class name for anything else.

    ``watch already running``, ``no distinctive strings``, and ``<id> is not a hunt rule`` tell the
    operator what to do. A missing candidate or confirmed file names what was not found. An
    unexpected exception keeps its class name, as ``scan``, ``selftest``, and ``demo`` print it.
    """
    if isinstance(exc, FileNotFoundError):
        return f"not found: {exc}"
    if isinstance(exc, ValueError | RuntimeError):
        return str(exc) or exc.__class__.__name__
    return exc.__class__.__name__


def _echo_incomplete(exc: Exception) -> NoReturn:
    from yara_gate.rules import RuleDownloadError

    if isinstance(exc, RuleDownloadError):
        typer.echo(f"incomplete: {exc}", err=True)
    else:
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
    raise typer.Exit(code=2) from exc


def _echo_unguarded() -> None:
    """Name each rule file of the set just compiled that has no match-cap guard."""
    from yara_gate.rules import last_unguarded

    for key in last_unguarded():
        typer.echo(f"{key}: unguarded")


_NAMED_FAILURES: set[str] = set()


def _echo_local_failures(reason: str | None) -> None:
    """On stderr, name each local rule file that stopped the scan, once per process."""
    from yara_gate.rules import last_local_failures

    if reason != "local rule compile failed":
        return
    for line in last_local_failures():
        if line not in _NAMED_FAILURES:
            _NAMED_FAILURES.add(line)
            typer.echo(f"rule file failed: {_printable(line)}", err=True)


def _echo_shadows(skipped: list[str]) -> None:
    for line in skipped:
        if line.endswith(": shadowed by bundled"):
            typer.echo(line)


def _scan_path(
    path: Path,
    home: GatePaths,
    timeout_s: int,
    rules: Path | None,
    policy: ScanPolicy = ScanPolicy.default,
    follow_symlinks: bool = False,
    json_output: bool = False,
    *,
    use_releases: bool = False,
) -> int:
    from yara_gate.quarantine import (
        InboxSourceMissing,
        inbox_relative,
        process_inbox_file,
        scan_in_place,
    )

    home.ensure()
    try:
        info = path.lstat()
    except FileNotFoundError:
        typer.echo("incomplete: missing path", err=True)
        return 2
    except OSError as exc:
        # A path through a file, or a name too long to exist: no file, and the rest still scan.
        typer.echo(f"incomplete: {exc.__class__.__name__}", err=True)
        return 2
    files, unreadable = _list_files(path) if stat.S_ISDIR(info.st_mode) else ([path], [])
    worst = 0
    pending = [(item, False) for item in files] + [(item, True) for item in unreadable]
    for item, failed in pending:
        try:
            inside = not failed and inbox_relative(item, home.inbox) is not None
        except OSError as exc:
            reason = "missing path" if isinstance(exc, FileNotFoundError) else type(exc).__name__
            typer.echo(f"incomplete: {reason}", err=True)
            worst = 2
            continue
        if failed:
            result = _refuse_path(home, item, "directory not readable", policy)
        elif inside:
            try:
                result = process_inbox_file(
                    home,
                    item,
                    rules_dir=rules,
                    timeout_s=timeout_s,
                    policy=policy,
                    use_releases=use_releases,
                )
            except InboxSourceMissing:
                typer.echo("incomplete: missing path", err=True)
                worst = 2
                continue
        elif (item.is_symlink() or item.is_junction()) and (not follow_symlinks or item.is_dir()):
            result = _refuse_path(home, item, "symlink not followed", policy)
        else:
            result = scan_in_place(
                home,
                item,
                rules_dir=rules,
                timeout_s=timeout_s,
                policy=policy,
                use_releases=use_releases,
            )
        _emit(result, json_output)
        worst = max(worst, exit_code(result))
    return worst


def _scan_stdin(
    home: GatePaths,
    name: str,
    timeout_s: int,
    rules: Path | None,
    policy: ScanPolicy,
    json_output: bool,
) -> int:
    """Scan stdin in memory. Over 100 MiB is incomplete, with an unknown (zero) digest."""
    from yara_gate.report import write_reports
    from yara_gate.scanner import MAX_FILE_BYTES, scan_bytes

    home.ensure()
    data = sys.stdin.buffer.read(MAX_FILE_BYTES + 1)
    result = scan_bytes(data, name=name, timeout_s=timeout_s, rules_dir=rules, policy=policy)
    write_reports(home.reports, result)
    _emit(result, json_output)
    return exit_code(result)


def _emit(result: ScanResult, json_output: bool) -> None:
    from yara_gate.report import compact_report

    _echo_local_failures(result.incomplete_reason)
    if json_output:
        typer.echo(json.dumps(compact_report(result), separators=(",", ":")))
        return
    reason = f" reason={result.incomplete_reason}" if result.incomplete_reason else ""
    typer.echo(
        f"{result.verdict} sha256={result.sha256} findings={len(result.findings)} "
        f"units={result.units_scanned} exit={exit_code(result)}{reason}"
    )


def _list_files(root: Path) -> tuple[list[Path], list[Path]]:
    """Walk a directory without following a symlinked file or directory.

    A symlinked directory or a Windows junction is listed as an entry so the caller
    reports it; os.walk does not treat a junction as a link. A directory that cannot be
    listed goes in the second list; skipping it would read as clean.
    """
    found: list[Path] = []
    unreadable: list[Path] = []

    def record(exc: OSError) -> None:
        unreadable.append(Path(exc.filename) if exc.filename else root)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=record):
        base = Path(dirpath)
        links = [
            name for name in dirnames if (base / name).is_symlink() or (base / name).is_junction()
        ]
        dirnames[:] = [name for name in dirnames if name not in links]
        found.extend(base / name for name in [*filenames, *links])
    return sorted(found), sorted(unreadable)


def _refuse_path(
    home: GatePaths, path: Path, reason: str, policy: ScanPolicy = ScanPolicy.default
) -> ScanResult:
    """Report an outside path as incomplete without reading it."""
    from yara_gate.report import write_reports

    # A path need not be UTF-8: its own bytes are hashed, as the file system holds them.
    token = hashlib.sha256(os.fsencode(path)).hexdigest()
    result = ScanResult(
        sha256=token,
        verdict=Verdict.incomplete,
        incomplete_reason=reason,
        path=str(path),
        policy=policy,
    )
    write_reports(home.reports, result)
    return result


# The installed script name is `watch`. Typer uses the function name, so alias it.
app.command("watch")(watch_inbox)
