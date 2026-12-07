import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from yara_gate import rules
from yara_gate.rules import shipped_local_dir


@pytest.fixture(scope="session")
def _session_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("xdg-cache")


@pytest.fixture(autouse=True)
def _own_rule_cache(_session_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep compiled rules out of the user's cache directory.

    A scan writes its compiled rules there, and ``install_packs``, ``update_packs``, and
    ``promote`` delete the directory. One directory serves the session, so only the first scan
    of a ruleset compiles. A command run as a child process finds it through
    ``XDG_CACHE_HOME``, which platformdirs reads on Linux only: on macOS and Windows a child
    still uses the user's own cache.
    """
    monkeypatch.setattr("yara_gate.rules._user_cache_dir", lambda: _session_cache / "yara-gate")
    monkeypatch.setenv("XDG_CACHE_HOME", str(_session_cache))


def _shipped_rules_tree(dest: Path) -> Path:
    shutil.copytree(shipped_local_dir(), dest / "local")
    (dest / "vendor").mkdir()
    (dest / "rules.lock").write_text('{"packs": []}\n', encoding="utf-8")
    return dest


@pytest.fixture(scope="session")
def _session_rules(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _shipped_rules_tree(tmp_path_factory.mktemp("default-rules") / "rules")


@pytest.fixture(autouse=True)
def _shipped_rules_by_default(_session_rules: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A scan that names no rules tree reads the shipped rules and nothing else.

    The default root is the checkout's ``rules/``, or the user's installed root. Either holds
    vendor packs on a machine where ``setup`` or ``rules install`` has run, and a vendor match
    blocks, so the same test would pass on one machine and fail on the next.
    """
    monkeypatch.setenv("YARA_GATE_RULES", str(_session_rules))


@pytest.fixture
def forget_rules() -> Callable[[], None]:
    """Drop the rulesets this process remembers, as a new process starts with none.

    The four tables are filled together. Replacing ``_MEMO`` alone and restoring it afterwards
    leaves a remembered ruleset without its match-cap guard for every later test.
    """

    def forget() -> None:
        for table in (
            rules._MEMO,
            rules._VENDOR_NAMESPACES,
            rules._PLACED_SOURCES,
            rules._GUARDED,
        ):
            table.clear()

    forget()
    return forget


@pytest.fixture
def rules_copy(tmp_path: Path) -> Path:
    return _shipped_rules_tree(tmp_path / "rules")
