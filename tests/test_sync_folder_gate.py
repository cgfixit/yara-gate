"""The sync-folder example must read the entry it listed, never what a later link points at."""

import errno
import importlib.util
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
# The command installed beside this interpreter, not whichever yara-gate PATH finds first.
CLI = shutil.which("yara-gate", path=str(Path(sys.executable).parent)) or "yara-gate"
MARKER = "OUTSIDE-FOLDER-INERT-MARKER"


def _example() -> ModuleType:
    path = ROOT / "docs" / "examples" / "sync_folder_gate.py"
    spec = importlib.util.spec_from_file_location("sync_folder_gate", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _to_link(victim: Path, outside: Path) -> None:
    victim.unlink()
    victim.symlink_to(outside / "note.txt")


def _parent_to_link(victim: Path, outside: Path) -> None:
    shutil.rmtree(victim.parent)
    victim.parent.symlink_to(outside, target_is_directory=True)


def _to_fifo(victim: Path, outside: Path) -> None:
    victim.unlink()
    os.mkfifo(victim)


def _vanish(victim: Path, outside: Path) -> None:
    victim.unlink()


@pytest.mark.skipif(os.name == "nt", reason="these swaps use POSIX links and FIFOs")
@pytest.mark.parametrize("beneath", [True, False], ids=["openat", "lstat-then-open"])
@pytest.mark.parametrize("swap", [_to_link, _parent_to_link, _to_fifo, _vanish])
def test_an_entry_swapped_after_listing_is_not_read(
    tmp_path: Path,
    rules_copy: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    swap: Callable[[Path, Path], None],
    beneath: bool,
) -> None:
    example = _example()
    if not beneath:
        # The path Windows takes: no O_NOFOLLOW and no dir_fd.
        monkeypatch.setattr(example, "_OPEN_BENEATH", False)
    sync = tmp_path / "sync"
    victim = sync / "sub" / "note.txt"
    victim.parent.mkdir(parents=True)
    victim.write_text("an ordinary note\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "note.txt").write_text(MARKER + "\n", encoding="utf-8")
    settled_long_ago = victim.stat().st_mtime - 60
    os.utime(victim, (settled_long_ago, settled_long_ago))
    settled = example._settled

    def swap_after_the_listing(path: Path, info: os.stat_result) -> bool:
        ok = settled(path, info)
        swap(victim, outside)
        return bool(ok)

    monkeypatch.setattr(example, "_settled", swap_after_the_listing)
    home = tmp_path / "gate"
    argv = ["sync_folder_gate.py", str(sync), str(home), "--rules", str(rules_copy)]
    argv += ["--yara-gate", CLI]
    monkeypatch.setattr(sys, "argv", argv)

    assert example.main() == 0
    log = capsys.readouterr().out
    assert "skip\t'sub/note.txt'\t" in log
    assert "allowed" not in log and "held" not in log
    # Nothing was copied anywhere: not into the read set, not into review, not left in staging.
    for name in ("allowed", "held", "staging"):
        assert not any((home / name).iterdir())
    assert (outside / "note.txt").read_text(encoding="utf-8") == MARKER + "\n"


def test_a_settled_regular_file_is_still_staged_and_allowed(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    example = _example()
    sync = tmp_path / "sync"
    (sync / "sub").mkdir(parents=True)
    note = sync / "sub" / "note.txt"
    note.write_text("an ordinary note\n", encoding="utf-8")
    settled_long_ago = note.stat().st_mtime - 60
    os.utime(note, (settled_long_ago, settled_long_ago))
    home = tmp_path / "gate"
    argv = ["sync_folder_gate.py", str(sync), str(home), "--rules", str(rules_copy)]
    argv += ["--yara-gate", CLI]
    monkeypatch.setattr(sys, "argv", argv)

    assert example.main() == 0
    copies = [path for path in (home / "allowed").rglob("note.txt")]
    assert len(copies) == 1
    assert copies[0].read_text(encoding="utf-8") == "an ordinary note\n"
    assert note.read_text(encoding="utf-8") == "an ordinary note\n"


def test_staging_retries_a_regular_replacement_on_the_next_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    example = _example()
    # Exercise the same fallback on POSIX that runs natively on Windows.
    monkeypatch.setattr(example, "_OPEN_BENEATH", False)
    sync = tmp_path / "sync"
    sync.mkdir()
    note = sync / "note.txt"
    note.write_bytes(b"Monday")
    updated = sync / "updated.tmp"
    updated.write_bytes(b"Friday")
    staging = tmp_path / "staging"
    staging.mkdir()
    lstat = Path.lstat

    def finish_sync(path: Path) -> os.stat_result:
        info = lstat(path)
        if path == note:
            updated.replace(note)
        return info

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", finish_sync)
        with pytest.raises(example._NotRead):
            example._stage(sync, note, staging)

    assert list(staging.iterdir()) == []
    staged = example._stage(sync, note, staging)
    assert staged is not None and staged.read_bytes() == b"Friday"


def _settled_file(path: Path, data: bytes = b"an ordinary note\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (1_000_000_000, 1_000_000_000))
    return path


def _gate_argv(monkeypatch: pytest.MonkeyPatch, sync: Path, home: Path, rules: Path) -> None:
    argv = ["sync_folder_gate.py", str(sync), str(home), "--rules", str(rules)]
    monkeypatch.setattr(sys, "argv", [*argv, "--yara-gate", CLI])


def _copies(folder: Path) -> list[str]:
    sidecars = {"record.json", "withdrawn.json"}
    return sorted(path.name for path in folder.glob("*/*") if path.name not in sidecars)


@pytest.mark.parametrize("denied", ["lstat", "open"])
def test_an_unreadable_source_does_not_stop_the_pass(
    tmp_path: Path,
    rules_copy: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    denied: str,
) -> None:
    example = _example()
    sync, home = tmp_path / "sync", tmp_path / "gate"
    _gate_argv(monkeypatch, sync, home, rules_copy)
    gone = _settled_file(sync / "gone.txt", b"deleted later\n")
    assert example.main() == 0
    gone.unlink()
    _settled_file(sync / "locked.txt", b"held open by the client\n")
    _settled_file(sync / "later.txt")
    real_open = example._open_source

    def deny(root: Path, source: Path) -> int:
        if source.name == "locked.txt":
            raise PermissionError(errno.EACCES, "denied")
        return int(real_open(root, source))

    real_lstat = Path.lstat

    def deny_lstat(path: Path) -> os.stat_result:
        if path.name == "locked.txt":
            raise PermissionError(errno.EACCES, "denied")
        return real_lstat(path)

    with monkeypatch.context() as patch:
        if denied == "lstat":
            patch.setattr(Path, "lstat", deny_lstat)
        else:
            patch.setattr(example, "_open_source", deny)
        assert example.main() == 2
    assert "error\t'locked.txt'\t" in capsys.readouterr().out
    assert _copies(home / "allowed") == ["later.txt"]
    assert _copies(home / "withdrawn") == ["gone.txt"]
    assert example.main() == 0
    assert _copies(home / "allowed") == ["later.txt", "locked.txt"]


@pytest.mark.parametrize("answer", ["other bytes", "exit 1 without a record"])
def test_a_record_that_answers_nothing_holds_and_exits_2(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    example = _example()
    sync, home = tmp_path / "sync", tmp_path / "gate"
    _gate_argv(monkeypatch, sync, home, rules_copy)
    _settled_file(sync / "note.txt")
    real_scan = example._scan

    def other_bytes(*args: object) -> tuple[int, dict[str, object] | None]:
        if answer != "other bytes":
            return 1, None
        code, record = real_scan(*args)
        return code, {**record, "sha256": "0" * 64}

    monkeypatch.setattr(example, "_scan", other_bytes)
    assert example.main() == 2
    assert _copies(home / "held") == ["note.txt"]
    assert _copies(home / "allowed") == []


@pytest.mark.parametrize("name", ["record.json", "Record.JSON", "withdrawn.json"])
def test_a_source_named_like_a_sidecar_is_not_admitted(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    example = _example()
    sync, home = tmp_path / "sync", tmp_path / "gate"
    _gate_argv(monkeypatch, sync, home, rules_copy)
    source = _settled_file(sync / name, b'{"mine": 1}\n')
    assert example.main() == 2
    for folder in ("allowed", "held", "staging", "withdrawn"):
        assert not any((home / folder).iterdir())
    assert source.read_bytes() == b'{"mine": 1}\n'


def test_a_gate_home_inside_the_sync_folder_under_another_spelling_is_refused(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    example = _example()
    sync = tmp_path / "sync"
    sync.mkdir()
    alias = tmp_path / "SYNC"
    if not alias.exists():
        alias.symlink_to(sync, target_is_directory=True)
    _gate_argv(monkeypatch, sync, alias / "gate", rules_copy)
    assert example.main() == 2
    assert not any(sync.iterdir())
