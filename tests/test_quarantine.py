import hashlib
import os
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from yara_gate import quarantine
from yara_gate.models import ScanPolicy, Verdict, exit_code
from yara_gate.quarantine import (
    GatePaths,
    _drain,
    _InboxHandler,
    drain_inbox,
    process_inbox_file,
)
from yara_gate.samples import (
    EICAR,
    clean_text,
    eicar_bytes,
    injection_markdown,
    mini_pe,
    tag_smuggled_markdown,
)


def _home(tmp_path: Path) -> GatePaths:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    return home


def test_gate_directories_are_owner_only(tmp_path: Path) -> None:
    home = _home(tmp_path)
    folders = (home.root, home.inbox, home.quarantine, home.clean, home.blocked, home.reports)
    for folder in folders:
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_clean_lands_in_clean_with_reports(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    src = home.inbox / "notes.txt"
    src.write_bytes(clean_text())
    src.chmod(0o755)
    result = process_inbox_file(home, src, rules_dir=rules_copy)
    slot = home.clean / result.sha256
    assert result.verdict is Verdict.clean
    assert exit_code(result) == 0
    assert not src.exists()
    assert slot.is_dir()
    (stored,) = slot.iterdir()
    assert stored.name == "notes.txt"
    assert stored.read_bytes() == clean_text()
    assert stat.S_IMODE(stored.stat().st_mode) & 0o111 == 0
    assert (home.reports / f"{result.sha256}.sarif").is_file()
    assert (home.reports / f"{result.sha256}.json").is_file()


def test_block_lands_in_blocked_and_advisory_in_clean(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    blocked_src = home.inbox / "eicar.com"
    blocked_src.write_bytes(eicar_bytes())
    blocked = process_inbox_file(home, blocked_src, rules_dir=rules_copy)
    assert blocked.verdict is Verdict.block
    assert (home.blocked / blocked.sha256).is_dir()
    assert not (home.clean / blocked.sha256).exists()
    # The reports name the rule and never carry the bytes it matched.
    for suffix in ("json", "sarif"):
        report = (home.reports / f"{blocked.sha256}.{suffix}").read_text(encoding="utf-8")
        assert "eicar" in report.lower()
        assert EICAR.decode() not in report

    noted_src = home.inbox / "note.md"
    noted_src.write_bytes(injection_markdown())
    noted = process_inbox_file(home, noted_src, rules_dir=rules_copy)
    assert noted.verdict is Verdict.advisory
    assert (home.clean / noted.sha256).is_dir()


def test_hidden_tags_block(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    src = home.inbox / "hidden.md"
    src.write_bytes(tag_smuggled_markdown())
    result = process_inbox_file(home, src, rules_dir=rules_copy)
    assert result.verdict is Verdict.block
    assert (home.blocked / result.sha256).is_dir()


def test_oversize_stays_in_quarantine_without_reading(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    src = home.inbox / "big.bin"
    src.touch()
    with src.open("wb") as handle:
        handle.truncate(100 * 1024 * 1024 + 1)

    def no_read(fd: int, size: int) -> bytes:
        raise AssertionError("oversized intake must not read file data")

    monkeypatch.setattr(quarantine.os, "read", no_read)
    before = src.stat()
    result = process_inbox_file(home, src, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert exit_code(result) == 2
    assert result.incomplete_reason == "file exceeds 100MB"
    assert Path(result.path).parent == home.quarantine / "_rejected"
    assert os.path.samestat(before, Path(result.path).stat())
    assert not src.exists()
    assert not (home.clean / result.sha256).exists()
    assert not (home.blocked / result.sha256).exists()


def test_second_drop_of_the_same_bytes_converges(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    first = home.inbox / "a.txt"
    first.write_bytes(clean_text())
    process_inbox_file(home, first, rules_dir=rules_copy)
    second = home.inbox / "b.txt"
    second.write_bytes(clean_text())
    again = process_inbox_file(home, second, rules_dir=rules_copy)
    assert not second.exists()
    assert again.verdict is Verdict.clean
    assert again.sha256 == hashlib.sha256(clean_text()).hexdigest()


def _slots(home: GatePaths) -> list[str]:
    return sorted(
        f"{root.name}/{item.name}"
        for root in (home.quarantine, home.clean, home.blocked)
        for slot in root.iterdir()
        if slot.is_dir() and slot.name != "_rejected"
        for item in slot.iterdir()
    )


def test_same_bytes_under_a_new_name_are_scanned_under_that_name(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = _home(tmp_path)
    honest = home.inbox / "tool.exe"
    honest.write_bytes(mini_pe())
    assert process_inbox_file(home, honest, rules_dir=rules_copy).verdict is Verdict.clean
    disguised = home.inbox / "invoice.pdf"
    disguised.write_bytes(mini_pe())
    result = process_inbox_file(home, disguised, rules_dir=rules_copy)
    assert result.verdict is Verdict.block
    assert "filetype_mismatch_pe" in {finding.rule_id for finding in result.findings}
    assert Path(result.path).name == "invoice.pdf"
    assert _slots(home) == ["blocked/invoice.pdf"]
    report = (home.reports / f"{result.sha256}.json").read_text(encoding="utf-8")
    assert '"block"' in report and "invoice.pdf" in report and "tool.exe" not in report

    renamed = home.inbox / "tool.exe"
    renamed.write_bytes(mini_pe())
    assert process_inbox_file(home, renamed, rules_dir=rules_copy).verdict is Verdict.clean
    assert _slots(home) == ["clean/tool.exe"]


def test_copies_left_in_both_folders_collapse_to_one_slot(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    digest = hashlib.sha256(mini_pe()).hexdigest()
    for root, name in ((home.clean, "tool.exe"), (home.blocked, "invoice.pdf")):
        (root / digest).mkdir()
        (root / digest / name).write_bytes(mini_pe())
    src = home.inbox / "invoice.pdf"
    src.write_bytes(mini_pe())
    assert process_inbox_file(home, src, rules_dir=rules_copy).verdict is Verdict.block
    assert _slots(home) == ["blocked/invoice.pdf"]


def test_an_entry_replaced_during_the_copy_stays_in_the_inbox(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    src = home.inbox / "report.txt"
    src.write_bytes(clean_text())
    later = home.inbox / ".incoming"
    later.write_bytes(b"written after the first file was opened\n")
    copy = quarantine._copy_fd

    def replaced_mid_copy(fd: int, dest: Path) -> None:
        os.replace(later, src)
        copy(fd, dest)

    monkeypatch.setattr(quarantine, "_copy_fd", replaced_mid_copy)
    result = process_inbox_file(home, src, rules_dir=rules_copy)
    assert result.sha256 == hashlib.sha256(clean_text()).hexdigest()
    assert src.read_bytes() == b"written after the first file was opened\n"


def test_a_failed_copy_on_resubmission_keeps_the_clean_copy(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    first = home.inbox / "notes.txt"
    first.write_bytes(clean_text())
    clean = process_inbox_file(home, first, rules_dir=rules_copy)
    assert clean.verdict is Verdict.clean
    report = (home.reports / f"{clean.sha256}.json").read_bytes()

    def grew_mid_copy(fd: int, dest: Path) -> None:
        raise quarantine.IntakeRejected("file exceeds 100MB")

    monkeypatch.setattr(quarantine, "_copy_fd", grew_mid_copy)
    again = home.inbox / "notes.txt"
    again.write_bytes(clean_text())
    retry = process_inbox_file(home, again, rules_dir=rules_copy)
    assert retry.verdict is Verdict.incomplete
    assert (home.clean / clean.sha256 / "notes.txt").read_bytes() == clean_text()
    assert not (home.quarantine / clean.sha256).exists()
    assert not list(home.quarantine.glob(".staged-*"))
    assert (home.reports / f"{clean.sha256}.json").read_bytes() == report


@pytest.mark.parametrize("nofollow", [True, False])
def test_two_submitters_leave_only_the_successful_scan_event(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, nofollow: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    if not nofollow:
        monkeypatch.setattr(quarantine, "_NOFOLLOW", None)
    home = _home(tmp_path)
    source = home.inbox / "ordinary.txt"
    source.write_bytes(clean_text())
    discovered = threading.Barrier(2)

    def submit() -> object:
        assert source.is_file()
        discovered.wait(timeout=10)
        try:
            return process_inbox_file(home, source, rules_dir=rules_copy)
        except FileNotFoundError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(submit) for _ in range(2)]
        results = [future.result(timeout=30) for future in futures]
    assert sum(isinstance(result, FileNotFoundError) for result in results) == 1
    assert len(list((home.reports / "events").glob("*.json"))) == 1
    assert not list(home.reports.glob("rejected-*"))
    assert not list((home.quarantine / "_rejected").glob("*"))
    assert (home.clean / hashlib.sha256(clean_text()).hexdigest() / source.name).is_file()


def test_entry_missing_before_rejection_writes_no_report(tmp_path: Path) -> None:
    home = _home(tmp_path)
    with pytest.raises(FileNotFoundError):
        quarantine._reject_entry(home, home.inbox / "gone", "not a regular file")
    assert not list(home.reports.rglob("*.json"))


def test_drain_scans_files_already_in_the_inbox(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    src = home.inbox / "notes.txt"
    src.write_bytes(clean_text())
    drain_inbox(home, rules_dir=rules_copy)
    digest = hashlib.sha256(clean_text()).hexdigest()
    assert (home.clean / digest).is_dir()
    assert not src.exists()


def test_handler_scans_dotfiles(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    hidden = home.inbox / ".secret"
    hidden.write_bytes(eicar_bytes())
    _InboxHandler(home, rules_copy, 30).handle(hidden)
    assert not hidden.exists()
    assert list(home.clean.iterdir()) == []
    assert len(list(home.blocked.rglob(".secret"))) == 1


def test_handler_rejects_directories_without_scanning_children(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = _home(tmp_path)
    folder = home.inbox / ".folder"
    folder.mkdir()
    child = folder / "child.txt"
    child.write_bytes(clean_text())
    handler = _InboxHandler(home, rules_copy, 30)
    quarantine._dispatch(SimpleNamespace(src_path=str(folder), is_directory=True), handler)
    assert not folder.exists()
    rejected = next((home.quarantine / "_rejected").iterdir())
    assert (rejected / "child.txt").read_bytes() == clean_text()
    assert len(list(home.reports.glob("rejected-*.json"))) == 1
    assert not list(home.clean.iterdir())
    handler.handle(home.inbox)
    assert home.inbox.is_dir()


@pytest.mark.parametrize("copying", [False, True])
def test_growing_intake_reads_at_most_limit_plus_one_and_cleans_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, copying: bool
) -> None:
    src = tmp_path / "growing.bin"
    src.write_bytes(b"x")
    dest = tmp_path / "copy.bin"
    dest.write_bytes(b"previous copy")
    read = os.read
    consumed = 0

    def grow_then_read(fd: int, size: int) -> bytes:
        nonlocal consumed
        if consumed == 0:
            with src.open("ab") as writer:
                writer.truncate(quarantine.MAX_FILE_BYTES + 10)
        chunk = read(fd, size)
        consumed += len(chunk)
        return chunk

    monkeypatch.setattr(quarantine.os, "read", grow_then_read)
    fd = quarantine._open_regular(src)
    try:
        with pytest.raises(quarantine.IntakeRejected, match="file exceeds 100MB"):
            if copying:
                quarantine._copy_fd(fd, dest)
            else:
                quarantine._hash_fd(fd)
    finally:
        os.close(fd)
    assert consumed == quarantine.MAX_FILE_BYTES + 1
    assert dest.read_bytes() == b"previous copy"
    assert not list(tmp_path.glob(".partial-*"))


def test_copy_failure_removes_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "source"
    src.write_bytes(b"original")
    fd = quarantine._open_regular(src)

    def fail(fd: int, size: int) -> bytes:
        raise OSError("read failure")

    monkeypatch.setattr(quarantine.os, "read", fail)
    try:
        with pytest.raises(OSError, match="read failure"):
            quarantine._copy_fd(fd, tmp_path / "dest")
    finally:
        os.close(fd)
    assert src.read_bytes() == b"original"
    assert not list(tmp_path.glob(".partial-*"))


def _rejected_report(home: GatePaths, result_sha: str) -> str:
    return (home.reports / f"rejected-{result_sha}.json").read_text(encoding="utf-8")


def test_rejected_entry_report_records_the_policy(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    link = home.inbox / "link.txt"
    link.symlink_to(outside)
    result = process_inbox_file(home, link, rules_dir=rules_copy, policy=ScanPolicy.agent_ingest)
    assert result.verdict is Verdict.incomplete
    assert result.policy is ScanPolicy.agent_ingest
    report = next(home.reports.glob("rejected-*.json")).read_text(encoding="utf-8")
    assert '"policy": "agent-ingest"' in report


def test_symlink_in_inbox_is_rejected_not_copied(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    outside = tmp_path / "outside.txt"
    marker = "OUTSIDE-TARGET-do-not-copy"
    outside.write_text(marker, encoding="utf-8")
    link = home.inbox / "link.txt"
    link.symlink_to(outside)
    drain_inbox(home, rules_dir=rules_copy)
    assert outside.read_text(encoding="utf-8") == marker
    assert list(home.clean.iterdir()) == []
    assert list(home.blocked.iterdir()) == []
    assert not link.exists()
    rejected = list((home.quarantine / "_rejected").iterdir())
    assert len(rejected) == 1
    assert rejected[0].is_symlink()
    reports = list(home.reports.glob("rejected-*.json"))
    assert len(reports) == 1
    body = reports[0].read_text(encoding="utf-8")
    assert "symlink rejected" in body
    assert marker not in body
    assert str(outside) not in body


def test_rejected_entry_whose_name_is_not_utf8_moves_aside_and_the_rest_are_read(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = _home(tmp_path)
    link = os.fsencode(home.inbox) + b"/l\xff.txt"
    try:
        os.symlink(os.fsencode(tmp_path / "outside.txt"), link)
        os.mkdir(os.fsencode(home.inbox) + b"/d\xff")
    except (OSError, NotImplementedError):
        pytest.skip("this file system keeps only UTF-8 names")
    later = home.inbox / "zz.txt"
    later.write_bytes(clean_text())
    drain_inbox(home, rules_dir=rules_copy)
    assert list(home.inbox.iterdir()) == []
    assert len(list((home.quarantine / "_rejected").iterdir())) == 2
    assert len(list(home.reports.glob("rejected-*.json"))) == 2
    assert [item.name for item in home.clean.iterdir()] == [
        hashlib.sha256(clean_text()).hexdigest()
    ]


def test_long_inbox_name_is_quarantined_and_scanned(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    src = home.inbox / ("a" * 251 + ".txt")
    src.write_bytes(clean_text())
    result = process_inbox_file(home, src, rules_dir=rules_copy)
    assert result.verdict is Verdict.clean
    assert not src.exists()
    assert [item.name for item in (home.clean / result.sha256).iterdir()] == [src.name]


def test_long_symlink_name_is_rejected(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    link = home.inbox / ("\u00e9" * 120 + ".txt")
    link.symlink_to(outside)
    result = process_inbox_file(home, link, rules_dir=rules_copy)
    assert result.incomplete_reason == "symlink rejected"
    assert not link.exists()
    rejected = list((home.quarantine / "_rejected").iterdir())
    assert len(rejected) == 1
    assert rejected[0].is_symlink()
    assert len(os.fsencode(rejected[0].name)) <= 255


def test_dangling_symlink_is_rejected_with_report(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    link = home.inbox / "missing.txt"
    link.symlink_to(tmp_path / "no-such-file")
    result = process_inbox_file(home, link, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert exit_code(result) == 2
    assert result.incomplete_reason == "symlink rejected"
    assert not link.exists()
    body = _rejected_report(home, result.sha256)
    assert "symlink rejected" in body
    assert "no-such-file" not in body


def test_hardlink_in_inbox_is_rejected(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    outside = tmp_path / "outside.txt"
    marker = "HARDLINK-TARGET-do-not-copy"
    outside.write_text(marker, encoding="utf-8")
    link = home.inbox / "hard.txt"
    os.link(outside, link)
    result = process_inbox_file(home, link, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "hardlink rejected"
    assert exit_code(result) == 2
    assert outside.read_text(encoding="utf-8") == marker
    assert list(home.clean.iterdir()) == []
    assert marker not in _rejected_report(home, result.sha256)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
def test_fifo_in_inbox_is_rejected(tmp_path: Path, rules_copy: Path) -> None:
    home = _home(tmp_path)
    fifo = home.inbox / "pipe.fifo"
    os.mkfifo(fifo)
    result = process_inbox_file(home, fifo, rules_dir=rules_copy)
    assert result.incomplete_reason == "not a regular file"
    assert exit_code(result) == 2
    assert list(home.clean.iterdir()) == []
    assert not fifo.exists()


def test_dotfile_rescan_under_a_stricter_policy_leaves_clean(
    tmp_path: Path, rules_copy: Path
) -> None:
    home = _home(tmp_path)
    first = home.inbox / ".note.md"
    first.write_bytes(injection_markdown())
    assert process_inbox_file(home, first, rules_dir=rules_copy).verdict is Verdict.advisory
    again = home.inbox / ".note.md"
    again.write_bytes(injection_markdown())
    result = process_inbox_file(home, again, rules_dir=rules_copy, policy=ScanPolicy.agent_ingest)
    assert result.verdict is Verdict.block
    assert not any(home.clean.rglob(".note.md"))
    assert len(list(home.blocked.rglob(".note.md"))) == 1


def test_drain_of_settled_files_does_not_sleep_per_file(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    old = time.time() - 10
    for index in range(40):
        path = home.inbox / f"n{index}.txt"
        path.write_text(f"note {index}\n")
        os.utime(path, (old, old))
    started = time.monotonic()
    drain_inbox(home, rules_dir=rules_copy)
    elapsed = time.monotonic() - started
    assert len(list(home.clean.iterdir())) == 40
    assert not list(home.inbox.iterdir())
    # 40 files at the old fixed 0.2 s each would be 8 s before any scan work.
    assert elapsed < 4.0


def test_watcher_waits_across_a_pause_and_restarts_on_growth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rules_copy: Path
) -> None:
    home = _home(tmp_path)
    target = home.inbox / "letter.txt"
    handler = _InboxHandler(home, rules_copy, 30)
    first = b"The first half.\n"
    last = b"The other half.\n"
    start = time.time_ns()
    now = start
    monkeypatch.setattr(time, "time_ns", lambda: now)
    with target.open("wb") as handle:
        handle.write(first)
        handle.flush()
        os.utime(target, ns=(start, start))
        for elapsed in (0, 500_000_000, 1_000_000_000, 1_200_000_000):
            now = start + elapsed
            _drain(handler, home, wait=False)
            assert target.is_file()
            assert not any(home.clean.iterdir())
        handle.write(last)
    updated = now
    os.utime(target, ns=(updated, updated))
    for elapsed in (300_000_000, 800_000_000, 1_300_000_000):
        now = updated + elapsed
        _drain(handler, home, wait=False)
        assert target.is_file()
    now = updated + 1_800_000_000
    _drain(handler, home, wait=False)
    digest = hashlib.sha256(first + last).hexdigest()
    assert (home.clean / digest / target.name).read_bytes() == first + last
    assert not target.exists()
    assert handler._pending == {}


def test_watch_pass_waits_for_a_file_still_being_written(tmp_path: Path, rules_copy: Path) -> None:
    home = GatePaths(tmp_path / "gate")
    home.ensure()
    target = home.inbox / "slow.txt"
    chunks = [f"chunk {index} of ordinary notes\n".encode() for index in range(5)]

    def writer() -> None:
        with target.open("wb") as handle:
            for chunk in chunks:
                handle.write(chunk)
                handle.flush()
                time.sleep(0.3)

    thread = threading.Thread(target=writer)
    thread.start()
    handler = _InboxHandler(home, rules_copy, 30)
    scanned_early = False
    while thread.is_alive():
        _drain(handler, home, wait=False)
        if list(home.clean.iterdir()) or list(home.blocked.iterdir()):
            scanned_early = True
        time.sleep(0.1)
    thread.join()
    assert not scanned_early
    # Poll through the quiet period so a slow runner cannot race the last write.
    digest = hashlib.sha256(b"".join(chunks)).hexdigest()
    deadline = time.monotonic() + 5.0
    while not (home.clean / digest).is_dir() and time.monotonic() < deadline:
        _drain(handler, home, wait=False)
        time.sleep(0.1)
    assert (home.clean / digest).is_dir()
    assert not target.exists()
    assert handler._pending == {}


def test_rejection_report_failure_keeps_entry_in_inbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "directory"
    source.mkdir()

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("report failed")

    monkeypatch.setattr(quarantine, "write_reports", fail)
    with pytest.raises(OSError, match="report failed"):
        process_inbox_file(home, source)
    assert source.is_dir()
    assert list((home.quarantine / "_rejected").iterdir()) == []


def test_retry_finishes_pending_intake_under_original_policy(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "held.md"
    source.write_bytes(injection_markdown())

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("report failed")

    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "write_reports", fail)
        with pytest.raises(OSError, match="report failed"):
            process_inbox_file(home, source, rules_dir=rules_copy, policy=ScanPolicy.agent_ingest)

    assert not source.exists()
    assert home.pending_intake.is_file()
    other = home.inbox / "ordinary.txt"
    other.write_text("Ordinary release notes.\n", encoding="utf-8")
    assert process_inbox_file(home, other, rules_dir=rules_copy).verdict is Verdict.clean
    assert not home.pending_intake.exists()
    assert list(home.blocked.glob("*/held.md"))[0].read_bytes() == injection_markdown()
    assert not list(home.clean.glob("*/held.md"))


def test_retry_consumes_original_left_after_pending_copy(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "ordinary.txt"
    source.write_text("Ordinary release notes.\n", encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
        quarantine.intake(home, source, rules_dir=rules_copy)
    assert source.is_file()

    result = process_inbox_file(home, source, rules_dir=rules_copy)

    assert result.verdict is Verdict.clean
    assert not source.exists()
    assert (home.clean / result.sha256 / source.name).is_file()
    assert len(list((home.reports / "events").glob("*.json"))) == 1


def test_case_alias_retry_uses_the_requested_policy(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yara_gate.held import held_items

    home = _home(tmp_path)
    folder = home.inbox / "folder"
    folder.mkdir()
    source = folder / "notes.txt"
    source.write_bytes(injection_markdown())
    alias = home.root / "INBOX" / "FOLDER" / "NOTES.TXT"
    if not alias.exists():
        pytest.skip("requires a case-insensitive volume")
    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "_unlink_entry", lambda *_: False)
        quarantine.intake(home, source, rules_dir=rules_copy)
    result = process_inbox_file(home, alias, rules_dir=rules_copy, policy=ScanPolicy.agent_ingest)
    assert result.verdict is Verdict.block
    assert result.policy is ScanPolicy.agent_ingest
    assert not source.exists()
    assert not home.pending_intake.exists()
    assert (home.blocked / result.sha256 / alias.name).is_file()
    assert [p.name for p in (home.blocked / result.sha256).iterdir()] == [alias.name]
    assert held_items(home)[0]["sha256"] == result.sha256
    assert len(list((home.reports / "events").glob("*.json"))) == 1


def test_explicit_retry_uses_the_requested_policy(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "review.md"
    source.write_bytes(injection_markdown())
    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
        quarantine.intake(home, source, rules_dir=rules_copy)

    result = process_inbox_file(home, source, rules_dir=rules_copy, policy=ScanPolicy.agent_ingest)

    assert result.policy is ScanPolicy.agent_ingest
    assert result.verdict is Verdict.block
    assert (home.blocked / result.sha256 / source.name).is_file()
    assert not (home.clean / result.sha256).exists()
    assert len(list((home.reports / "events").glob("*.json"))) == 1


@pytest.mark.parametrize("recovery", [False, True])
def test_intake_compares_path_and_descriptor_times_separately(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, recovery: bool
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "note.txt"
    source.write_bytes(clean_text())
    previous = process_inbox_file(home, source, rules_dir=rules_copy)
    source.write_bytes(clean_text())
    named = source.lstat()
    original = os.fstat

    class HandleTimes:
        def __init__(self, info: os.stat_result) -> None:
            self.info = info
            self.st_ctime_ns = info.st_ctime_ns + 100
            self.st_mtime_ns = info.st_mtime_ns // 1_000_000 * 1_000_000

        def __getattr__(self, name: str) -> object:
            return getattr(self.info, name)

    def fstat(fd: int) -> os.stat_result | HandleTimes:
        info = original(fd)
        return HandleTimes(info) if os.path.samestat(info, named) else info

    monkeypatch.setattr(quarantine, "_NOFOLLOW", None)
    monkeypatch.setattr(os, "fstat", fstat)
    if recovery:
        with monkeypatch.context() as patch:
            patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
            quarantine.intake(home, source, rules_dir=rules_copy)
        assert source.exists()
        with quarantine._gate_lock(home):
            result = quarantine._finish_pending_intake(home)
        assert result is not None
    else:
        result = process_inbox_file(home, source, rules_dir=rules_copy)
    assert result.verdict is Verdict.clean
    assert result.sha256 == previous.sha256
    assert (home.clean / previous.sha256 / source.name).read_bytes() == clean_text()
    assert not source.exists()
    assert not home.pending_intake.exists()
    assert len(list((home.reports / "events").glob("*.json"))) == 2


@pytest.mark.parametrize("replace_name", [False, True])
def test_changed_path_between_open_and_first_snapshot_is_left_alone(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, replace_name: bool
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "note.txt"
    moved = tmp_path / "moved.txt"
    moved.write_bytes(clean_text())
    if replace_name:
        source.write_bytes(b"Next submission")
    # Model the still-open descriptor without unlinking an open file on Windows.
    original = quarantine._open_regular
    monkeypatch.setattr(quarantine, "_open_regular", lambda _: original(moved))
    result = process_inbox_file(home, source, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "entry changed during intake"
    assert not home.pending_intake.exists()
    assert not list(home.quarantine.iterdir())
    if replace_name:
        assert source.read_bytes() == b"Next submission"
    else:
        assert not source.exists()


@pytest.mark.parametrize("phase", ["copy", "unlink", "scan"])
def test_changed_source_is_retained_without_admitting_snapshot(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "growing.txt"
    original = clean_text()
    addition = b"The final section of the document.\n"
    source.write_bytes(original)
    copy = quarantine._copy_fd
    unlink = quarantine._unlink_entry
    scan = quarantine.scan_file

    def append() -> None:
        with source.open("ab") as writer:
            writer.write(addition)

    def copy_then_append(fd: int, dest: Path) -> None:
        copy(fd, dest)
        append()

    def append_then_unlink(src: Path, info: os.stat_result) -> None:
        append()
        unlink(src, info)

    def scan_then_append(*args: object, **kwargs: object) -> object:
        result = scan(*args, **kwargs)
        append()
        return result

    with monkeypatch.context() as patch:
        if phase == "copy":
            patch.setattr(quarantine, "_copy_fd", copy_then_append)
        elif phase == "unlink":
            patch.setattr(quarantine, "_unlink_entry", append_then_unlink)
        else:
            patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
            patch.setattr(quarantine, "scan_file", scan_then_append)
        result = process_inbox_file(home, source, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "entry changed during intake"
    assert source.read_bytes() == original + addition
    assert not list(home.clean.iterdir())
    assert not list(home.blocked.iterdir())
    assert not list(home.quarantine.glob(".staged-*"))
    assert not (home.quarantine / "_rejected").exists()
    again = process_inbox_file(home, source, rules_dir=rules_copy)
    assert again.verdict is Verdict.clean
    assert again.sha256 == hashlib.sha256(original + addition).hexdigest()
    assert (home.clean / again.sha256 / source.name).read_bytes() == original + addition
    assert not source.exists()


def test_changed_resubmission_preserves_previous_copy_and_report(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "notes.txt"
    source.write_bytes(clean_text())
    previous = process_inbox_file(home, source, rules_dir=rules_copy)
    report = home.reports / f"{previous.sha256}.json"
    report_bytes = report.read_bytes()
    source.write_bytes(clean_text())
    copy = quarantine._copy_fd

    def copy_then_append(fd: int, dest: Path) -> None:
        copy(fd, dest)
        with source.open("ab") as writer:
            writer.write(b"Final paragraph.\n")

    monkeypatch.setattr(quarantine, "_copy_fd", copy_then_append)
    result = process_inbox_file(home, source, rules_dir=rules_copy)
    assert result.verdict is Verdict.incomplete
    assert source.is_file()
    assert (home.clean / previous.sha256 / source.name).read_bytes() == clean_text()
    assert report.read_bytes() == report_bytes
    assert not home.pending_intake.exists()


def test_recovery_holds_snapshot_when_original_source_grew(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "growing.txt"
    source.write_bytes(clean_text())
    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
        placed = quarantine.intake(home, source, rules_dir=rules_copy)
    with source.open("ab") as writer:
        writer.write(b"Final paragraph.\n")
    with quarantine._gate_lock(home):
        result = quarantine._finish_pending_intake(home)
    assert result is not None and result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "entry changed during intake"
    assert source.read_bytes() == clean_text() + b"Final paragraph.\n"
    assert placed.is_file()
    assert not list(home.clean.iterdir())
    assert not home.pending_intake.exists()


def test_recovery_holds_change_observed_at_unlink(
    tmp_path: Path, rules_copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    source = home.inbox / "growing.txt"
    source.write_bytes(clean_text())
    with monkeypatch.context() as patch:
        patch.setattr(quarantine, "_unlink_entry", lambda *_: None)
        placed = quarantine.intake(home, source, rules_dir=rules_copy)
    unlink = quarantine._unlink_entry

    def append_then_unlink(src: Path, copied: os.stat_result) -> bool:
        with src.open("ab") as writer:
            writer.write(b"Final paragraph.\n")
        return unlink(src, copied)

    monkeypatch.setattr(quarantine, "_unlink_entry", append_then_unlink)
    with quarantine._gate_lock(home):
        result = quarantine._finish_pending_intake(home)
    assert result is not None and result.verdict is Verdict.incomplete
    assert result.incomplete_reason == "entry changed during intake"
    assert source.read_bytes() == clean_text() + b"Final paragraph.\n"
    assert placed.is_file()
    assert not list(home.clean.iterdir())
