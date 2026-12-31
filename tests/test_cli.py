import os
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from yara_gate.samples import clean_text, eicar_bytes, injection_markdown

ROOT = Path(__file__).resolve().parents[1]
# The command installed beside this interpreter, not whichever yara-gate PATH finds first.
CLI = shutil.which("yara-gate", path=str(Path(sys.executable).parent)) or "yara-gate"


def _run(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [CLI, *args, "--home", str(home)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_version() -> None:
    proc = subprocess.run(
        [CLI, "--version"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    # The package's own number and the one the wheel is built under are kept by hand.
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert proc.stdout.strip() == f"yara-gate {project['version']}"


def test_cli_scan_of_inbox_symlink_exits_2(tmp_path: Path) -> None:
    home = tmp_path / "gate"
    inbox = home / "inbox"
    inbox.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret-target", encoding="utf-8")
    link = inbox / "link.txt"
    link.symlink_to(outside)
    rules = tmp_path / "rules"
    local = rules / "local"
    local.mkdir(parents=True)
    (local / "ok.yar").write_text(
        "rule ok { condition: false }\n",
        encoding="utf-8",
    )
    proc = _run(home, "scan", str(link), "--rules", str(rules))
    assert proc.returncode == 2
    assert "symlink rejected" in proc.stdout
    assert "secret-target" not in proc.stdout
    assert "secret-target" not in proc.stderr
    assert outside.read_text(encoding="utf-8") == "secret-target"
    assert not any((home / "clean").glob("*"))


@pytest.mark.parametrize("nested", [False, True])
def test_case_alias_uses_inbox_intake(tmp_path: Path, rules_copy: Path, nested: bool) -> None:
    home = tmp_path / "gate"
    inbox = home / "inbox"
    inbox.mkdir(parents=True)
    alias = home / "INBOX"
    if not alias.exists():
        alias.mkdir()
    same = alias.samefile(inbox)
    parent = alias / "nested" if nested else alias
    parent.mkdir(exist_ok=True)
    path = parent / "notes.txt"
    path.write_text("Tuesday meeting notes.")
    proc = _run(home, "scan", str(path), "--rules", str(rules_copy))
    assert proc.returncode == 0, proc.stderr
    copies = list((home / "clean").glob("*/notes.txt"))
    assert path.exists() is not same
    assert len(copies) == int(same)
    if same:
        assert copies[0].read_text() == "Tuesday meeting notes."


@pytest.mark.skipif(os.name == "nt", reason="requires symlink creation")
def test_inbox_alias_never_follows_final_link(tmp_path: Path, rules_copy: Path) -> None:
    home = tmp_path / "gate"
    inbox = home / "inbox"
    inbox.mkdir(parents=True)
    alias = home / "Inbox"
    if not alias.exists():
        alias.symlink_to(inbox, target_is_directory=True)
    target = tmp_path / "outside.txt"
    target.write_text("Ordinary notes.")
    link = alias / "link.txt"
    link.symlink_to(target)
    proc = _run(home, "scan", str(link), "--follow-symlinks", "--rules", str(rules_copy))
    assert proc.returncode == 2
    assert "symlink rejected" in proc.stdout
    assert target.read_text() == "Ordinary notes."
    assert not link.is_symlink()
    assert [entry.is_symlink() for entry in (home / "quarantine/_rejected").iterdir()] == [True]
    assert not list((home / "clean").iterdir())


def test_dir_scan_does_not_follow_symlinks(tmp_path: Path) -> None:
    home = tmp_path / "gate"
    home.mkdir()
    folder = tmp_path / "folder"
    folder.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret-target", encoding="utf-8")
    (folder / "link.txt").symlink_to(outside)
    (folder / "plain.txt").write_text("hello\n", encoding="utf-8")
    rules = tmp_path / "rules"
    local = rules / "local"
    local.mkdir(parents=True)
    (local / "ok.yar").write_text("rule ok { condition: false }\n", encoding="utf-8")
    proc = _run(home, "scan", str(folder), "--rules", str(rules))
    assert proc.returncode == 2
    assert "symlink not followed" in proc.stdout
    assert "secret-target" not in proc.stdout
    assert outside.read_text(encoding="utf-8") == "secret-target"


@pytest.mark.parametrize("command", ["install", "update"])
def test_a_rule_download_refuses_without_the_flag(command: str, tmp_path: Path) -> None:
    root = tmp_path / "rules"
    proc = subprocess.run(
        [CLI, "rules", command, "--rules", str(root)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stderr.strip() == "refusing: pass --allow-network"
    # Refused before anything was staged or written.
    assert not root.exists()


def test_scan_exit_codes(tmp_path: Path, rules_copy: Path) -> None:
    home = tmp_path / "gate"
    clean = tmp_path / "notes.txt"
    clean.write_bytes(clean_text())
    noted = tmp_path / "note.md"
    noted.write_bytes(injection_markdown())
    blocked = tmp_path / "eicar.com"
    blocked.write_bytes(eicar_bytes())
    missing = tmp_path / "nope.txt"
    # The shipped rules alone: an operator's installed vendor packs must not decide these.
    rules = ("--rules", str(rules_copy))
    clean_proc = _run(home, "scan", str(clean), *rules)
    noted_proc = _run(home, "scan", str(noted), *rules)
    blocked_proc = _run(home, "scan", str(blocked), *rules)
    missing_proc = _run(home, "scan", str(missing), *rules)
    assert clean_proc.returncode == 0
    assert "clean" in clean_proc.stdout
    assert noted_proc.returncode == 0
    assert "advisory" in noted_proc.stdout
    assert blocked_proc.returncode == 1
    assert "block" in blocked_proc.stdout
    assert missing_proc.returncode == 2
    assert clean.is_file()
    assert blocked.is_file()


def test_a_path_that_cannot_exist_does_not_stop_the_paths_after_it(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = tmp_path / "gate"
    clean = tmp_path / "notes.txt"
    clean.write_bytes(clean_text())
    blocked = tmp_path / "eicar.com"
    blocked.write_bytes(eicar_bytes())
    # A path through a regular file is not a missing path; the system refuses it another way.
    proc = _run(home, "scan", str(clean / "x"), str(blocked), "--rules", str(rules_copy))
    assert proc.returncode == 2
    assert "incomplete:" in proc.stderr
    assert "block" in proc.stdout


def test_an_empty_path_is_not_the_working_directory(tmp_path: Path, rules_copy: Path) -> None:
    home = tmp_path / "gate"
    blocked = tmp_path / "eicar.com"
    blocked.write_bytes(eicar_bytes())
    work = tmp_path / "work"
    work.mkdir()
    (work / "eicar.com").write_bytes(eicar_bytes())
    proc = subprocess.run(
        [CLI, "scan", "", str(blocked), "--rules", str(rules_copy), "--home", str(home)],
        cwd=work,
        capture_output=True,
        text=True,
        check=False,
    )
    # An unset shell variable scans nothing; the paths after it still scan.
    assert proc.returncode == 2
    assert "incomplete: empty path" in proc.stderr
    assert proc.stdout.count("block") == 1


def test_every_path_option_refuses_an_empty_value(tmp_path: Path) -> None:
    """Path("") is the working directory: --home "" made it a gate, --rules "" a rules tree."""
    import inspect
    import typing

    from typer.models import OptionInfo
    from typer.testing import CliRunner

    from yara_gate.cli import app

    commands = [
        ([c.name or c.callback.__name__.replace("_", "-")], c.callback)
        for c in app.registered_commands
    ]
    for group in app.registered_groups:
        commands += [
            ([group.name, c.name or c.callback.__name__.replace("_", "-")], c.callback)
            for c in group.typer_instance.registered_commands
        ]
    options = []
    for words, callback in commands:
        hints = typing.get_type_hints(callback)
        for name, param in inspect.signature(callback).parameters.items():
            if Path in (hints[name], *typing.get_args(hints[name])):
                assert isinstance(param.default, OptionInfo), (words, name)
                options.append((words, param.default.param_decls[0]))
    assert len(options) >= 20
    for words, option in options:
        result = CliRunner().invoke(app, [*words, option, ""])
        assert result.exit_code == 2, (words, option, result.output)
        assert "empty path" in result.output, (words, option)
    assert not any(tmp_path.iterdir())


def _false_rules(tmp_path: Path) -> Path:
    rules = tmp_path / "rules"
    (rules / "local").mkdir(parents=True)
    (rules / "local" / "ok.yar").write_text("rule ok { condition: false }\n", encoding="utf-8")
    return rules


def test_dir_scan_reports_a_symlinked_directory(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "eicar.com").write_bytes(eicar_bytes())
    rules = _false_rules(tmp_path)
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "linkdir").symlink_to(outside, target_is_directory=True)
    proc = _run(tmp_path / "gate", "scan", str(folder), "--rules", str(rules))
    assert proc.returncode == 2
    assert "symlink not followed" in proc.stdout

    home = tmp_path / "gate2"
    (home / "inbox").mkdir(parents=True)
    link = home / "inbox" / "linkdir"
    link.symlink_to(outside, target_is_directory=True)
    proc = _run(home, "scan", str(home / "inbox"), "--rules", str(rules))
    assert proc.returncode == 2
    assert "symlink rejected" in proc.stdout
    assert not link.is_symlink()
    assert (outside / "eicar.com").read_bytes() == eicar_bytes()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode 000 directory")
def test_dir_scan_reports_an_unreadable_directory(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    hidden = folder / "sub"
    hidden.mkdir(parents=True)
    (hidden / "eicar.com").write_bytes(eicar_bytes())
    (folder / "plain.txt").write_bytes(clean_text())
    hidden.chmod(0)
    try:
        proc = _run(tmp_path / "gate", "scan", str(folder), "--rules", str(_false_rules(tmp_path)))
    finally:
        hidden.chmod(stat.S_IRWXU)
    assert proc.returncode == 2
    assert "directory not readable" in proc.stdout


def test_cli_import_does_not_load_the_scanner() -> None:
    """--version, rules, and demo start without compiling anything (issue #44)."""
    code = (
        "import sys, yara_gate.cli\n"
        "loaded = sorted(m for m in sys.modules if m.startswith(('yara_gate.', 'yara_x', "
        "'urllib.request', 'importlib.metadata')))\n"
        "print(' '.join(loaded))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    ).stdout.split()
    assert "yara_gate.cli" in out
    for heavy in ("yara_gate.scanner", "yara_gate.rules", "yara_gate.quarantine", "yara_x"):
        assert heavy not in out, out


def test_package_exports_resolve_lazily() -> None:
    code = (
        "import sys, yara_gate\n"
        "assert 'yara_gate.scanner' not in sys.modules\n"
        "yara_gate.scan_bytes, yara_gate.scan_file, yara_gate.ScanResult\n"
        "assert 'yara_gate.scanner' in sys.modules\n"
        "try:\n"
        "    yara_gate.nothing\n"
        "except AttributeError:\n"
        "    print('ok')\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "ok"


def test_missing_parent_does_not_stop_the_directory_scan(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from yara_gate import cli, quarantine

    home = quarantine.GatePaths(tmp_path / "gate")
    home.ensure()
    folder = home.inbox / "nested"
    folder.mkdir()
    missing = folder / "gone.txt"
    missing.write_text("First note.")
    later = home.inbox / "later.txt"
    later.write_text("Second note.")

    def listing(path: Path) -> tuple[list[Path], list[Path]]:
        missing.unlink()
        folder.rmdir()
        return [missing, later], []

    monkeypatch.setattr(cli, "_list_files", listing)
    result = CliRunner().invoke(
        cli.app, ["scan", str(home.inbox), "--home", str(home.root), "--rules", str(rules_copy)]
    )
    assert result.exit_code == 2
    assert "incomplete: missing path" in result.stderr
    assert not later.exists()
    assert [p.read_text() for p in home.clean.glob("*/later.txt")] == ["Second note."]


def test_missing_inbox_entry_continues_directory_and_later_targets(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from typer.testing import CliRunner

    from yara_gate import cli, quarantine

    home = quarantine.GatePaths(tmp_path / "gate")
    home.ensure()
    first = home.inbox / "a.txt"
    first.write_text("First ordinary document.\n", encoding="utf-8")
    second = home.inbox / "b.txt"
    second.write_text("Second ordinary document.\n", encoding="utf-8")
    outside = tmp_path / "later.txt"
    outside.write_text("Third ordinary document.\n", encoding="utf-8")
    process = quarantine.process_inbox_file

    def other_submitter_first(*args: object, **kwargs: object) -> object:
        if args[1] == first:
            process(*args, **kwargs)
        return process(*args, **kwargs)

    monkeypatch.setattr(quarantine, "process_inbox_file", other_submitter_first)
    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(home.inbox),
            str(outside),
            "--home",
            str(home.root),
            "--rules",
            str(rules_copy),
            "--json",
        ],
    )
    assert result.exit_code == 2
    assert "incomplete: missing path" in result.stderr
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(records) == 2
    assert all(record["verdict"] == "clean" for record in records)
    assert len(list(home.clean.glob("*/*.txt"))) == 2
    assert outside.is_file()
    assert len(list((home.reports / "events").glob("*.json"))) == 3
    assert not list(home.reports.glob("rejected-*"))


def test_missing_report_storage_is_not_a_missing_input(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from yara_gate import cli, quarantine

    home = quarantine.GatePaths(tmp_path / "gate")
    home.ensure()
    first = home.inbox / "first.txt"
    first.write_text("First ordinary document.\n", encoding="utf-8")
    later = home.inbox / "later.txt"
    later.write_text("Later ordinary document.\n", encoding="utf-8")

    def fail(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError("report storage unavailable")

    monkeypatch.setattr(quarantine, "write_reports", fail)
    result = CliRunner().invoke(
        cli.app,
        ["scan", str(first), str(later), "--home", str(home.root), "--rules", str(rules_copy)],
    )
    assert result.exit_code == 2
    assert "missing path" not in result.output
    assert "FileNotFoundError" in result.output
    assert later.is_file()
    assert home.pending_intake.is_file()
    assert not list(home.clean.iterdir())
