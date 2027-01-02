"""Load, pin, and promote YARA rules. Network runs only in ``update``."""

import functools
import hashlib
import io
import json
import ntpath
import os
import re
import secrets
import shutil
import tarfile
import threading
import time
import types
import urllib.error
import urllib.parse
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import IO, Any

import platformdirs

_STATUS = re.compile(r'(?m)^\s*status\s*=\s*"([^"]+)"')
# The name hunt gives a candidate it writes. Only such a file can be a candidate: a status
# line in any other rule file is metadata, and metadata does not implement policy.
HUNT_FILE = re.compile(r"hunt_[0-9a-f]{12}\.yar")
# private and global rules compile too, so they count.
_RULE_NAME = re.compile(r"(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z0-9_]+)")
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
_CACHE_SALT = b"yara-gate-rules-v5"
_ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "codeload.github.com",
        "api.github.com",
        "release-assets.githubusercontent.com",
    }
)
_DOWNLOAD_CAP = 300 * 1024 * 1024
# Per pack, what extraction may write: the reviewed packs hold about 1,800 rule files, and a
# few MB of compressed download must not expand without limit on disk.
_VENDOR_MAX_FILES = 20_000
_VENDOR_MAX_BYTES = _DOWNLOAD_CAP
Transport = Callable[[str], bytes]


@dataclass(frozen=True, slots=True)
class PreparedRules:
    """One scan's rules and their namespace, placement and match-cap metadata."""

    rules: object | None
    skipped: tuple[str, ...]
    error: str | None
    compiled: int
    digest: str | None
    vendor_dirs: Mapping[str, str] = field(default_factory=dict)
    placed: Mapping[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    guard: "GuardedRules | None" = None


_MEMO: PreparedRules | None = None
# Why each non-vendor file failed in the last compile that stopped on one, for the CLI to name.
_LOCAL_FAILURES: list[str] = []
_ERROR_CODE = re.compile(r"error\[(E\d+)\]: ([^\n]*)")
_ERROR_LINE = re.compile(r"--> [^\n]*:(\d+):\d+")
# YARA-X keeps this many matches of each string and then drops the rest without notice
# (DEFAULT_MAX_MATCHES_PER_PATTERN in yara-x 1.24.0, lib/src/scanner/matches.rs; 1.25.0 keeps
# the same count, found by scanning 1,500,000 matches of one string).
MATCH_LIMIT = 1_000_000
# A scan that fills a list is read again once with this limit.
RESCAN_LIMIT = 4_000_000
# Every match-cap guard logs this, then its rule's name and the count of the full list.
GUARD_LOG_PREFIX = "yara-gate match cap: "
# Names the guard format in the cache file names: a change to how guards are built must not
# load guards built the old way for the same rules.
_GUARD_FORMAT = "3"
# In the guarded ruleset a bundled rule that reads where its matches lie is compiled as a
# private rule of this suffix, behind a public rule of its own name (see ``hidden_source``).
HIDDEN_SUFFIX = "__placed"
# The meta section of a rule body: from the brace to its strings or condition.
_RULE_SECTION = re.compile(r"^[ \t]*(strings|condition):[ \t]*$", re.MULTILINE)
_GUARD_HEAD = re.compile(r"(?:(?:private|global)\s+)*rule\s+(\w+)")
# The start of a rule, and the name it gives.
_RULE_START = re.compile(r"^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+(\w+)", re.MULTILINE)
# A condition that reads a match's place: @x[i], !x[i], @[i], $x in (..), #x in (..), $x at n.
_PLACEMENT = re.compile(r"[@!][A-Za-z0-9_]*\[|\bin\s*\(|\bat\b")
# Content hash of one rules directory. Later files in the same run stat instead of rereading.
_DIGEST: dict[str, tuple[tuple[object, ...], str]] = {}
# The sorted rule-file listing of one folder, keyed by folder, valid while every directory
# under it keeps its mtime. A directory touched within the racy window is never cached, so a
# file created in the same timestamp tick as the listing cannot be missed (git's "racily clean").
_LISTING: dict[str, tuple[tuple[tuple[str, int], ...], list[Path]]] = {}
_RACY_WINDOW_NS = 2_000_000_000


class RuleDownloadError(Exception):
    """A rule download failed. The message is safe to print."""


class RuleIntegrityError(RuleDownloadError, ValueError):
    """A downloaded pack did not match its pinned sha256. The message names the pack."""


class RulePackNameError(RuleDownloadError, ValueError):
    """A pack name cannot be used as a portable directory name."""


def _validate_pack_name(name: str) -> None:
    # Python 3.13 moved this check from pathlib to the path module. Locks
    # must work on Windows even when they are installed on a POSIX host.
    reserved = getattr(ntpath, "isreserved", None)
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or (reserved(name) if reserved else PureWindowsPath(name).is_reserved())
        or name.endswith((".", " "))
        or any(ord(char) < 32 or char in '<>:"|?*' for char in name)
    ):
        raise RulePackNameError("invalid pack name")


@dataclass(kw_only=True, slots=True)
class PackPin:
    name: str
    url: str
    pin: str
    sha256: str

    def __post_init__(self) -> None:
        _validate_pack_name(self.name)

    @classmethod
    def model_validate(cls, data: object) -> "PackPin":
        fields = ("name", "url", "pin", "sha256")
        if not isinstance(data, dict) or set(data) != set(fields):
            raise ValueError("invalid pack pin")
        if not all(isinstance(data[key], str) for key in fields):
            raise ValueError("invalid pack pin")
        return cls(**{key: data[key] for key in fields})


@dataclass(kw_only=True, slots=True)
class RulesLock:
    packs: list[PackPin]
    installed_vendor_files: list[str] | None = None

    @classmethod
    def model_validate(cls, data: object) -> "RulesLock":
        """Parse a decoded lock. Anything unexpected raises ValueError, as the loader expects."""
        if not isinstance(data, dict) or not set(data) <= {"packs", "installed_vendor_files"}:
            raise ValueError("invalid rules.lock")
        packs = data.get("packs")
        if not isinstance(packs, list):
            raise ValueError("invalid rules.lock")
        installed = data.get("installed_vendor_files")
        if installed is not None and (
            not isinstance(installed, list) or not all(isinstance(item, str) for item in installed)
        ):
            raise ValueError("invalid rules.lock")
        return cls(
            packs=[PackPin.model_validate(item) for item in packs], installed_vendor_files=installed
        )

    def model_dump_json(self, *, indent: int | None = None, exclude_none: bool = False) -> str:
        data: dict[str, object] = {"packs": [asdict(pack) for pack in self.packs]}
        if self.installed_vendor_files is not None or not exclude_none:
            data["installed_vendor_files"] = self.installed_vendor_files
        separators = (",", ": ") if indent else (",", ":")
        return json.dumps(data, indent=indent, separators=separators, ensure_ascii=False)


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def bundled_local_dir() -> Path | None:
    path = Path(__file__).resolve().parent / "bundled_rules" / "local"
    if path.is_dir() and any(path.glob("*.yar")):
        return path
    return None


def shipped_local_dir() -> Path:
    """Local rules shipped in the wheel, or the checkout copy in an editable install."""
    bundled = bundled_local_dir()
    if bundled is not None:
        return bundled
    return project_root() / "rules" / "local"


def shipped_benign_dir() -> Path:
    """Benign corpus shipped beside the packaged rules, else the checkout fixtures."""
    bundled = Path(__file__).resolve().parent / "bundled_rules" / "benign"
    if bundled.is_dir() and any(bundled.iterdir()):
        return bundled
    return project_root() / "tests" / "fixtures" / "benign"


def _same_path(left: Path, right: Path) -> bool:
    return left.expanduser().resolve() == right.expanduser().resolve()


def _readable_shipped_local() -> Path | None:
    path = shipped_local_dir()
    try:
        files = [
            item for item in path.iterdir() if item.is_file() and item.suffix in {".yar", ".yara"}
        ]
        if not files:
            return None
        files[0].read_bytes()
    except OSError:
        return None
    return path


def _is_shipped_tree(rules_dir: Path) -> bool:
    """True when local/ already contains every packaged rule name."""
    shipped = _readable_shipped_local()
    local = rules_dir / "local"
    if shipped is None or not local.is_dir():
        return False
    names = {
        item.name
        for item in shipped.iterdir()
        if item.is_file() and item.suffix in {".yar", ".yara"}
    }
    present = {item.name for item in local.iterdir() if item.is_file()}
    return bool(names) and names <= present


def _installed_overlay(rules_dir: Path) -> bool:
    """Packaged rules stay underneath a writable install root.

    The platform data directory always overlays, even when a user copied the
    shipped filenames into it. ``YARA_GATE_RULES`` overlays only when that
    directory is not already a copy of the shipped rules. An explicit
    ``--rules`` tree that contains those names is loaded once.
    """
    if _same_path(rules_dir, installed_rules_root()):
        return True
    env = os.environ.get("YARA_GATE_RULES")
    if not env or not _same_path(rules_dir, Path(env)):
        return False
    return not _is_shipped_tree(rules_dir)


def installed_rules_root() -> Path:
    return Path(platformdirs.user_data_dir("yara-gate"))


def default_rules_dir() -> Path:
    env = os.environ.get("YARA_GATE_RULES")
    if env:
        return Path(env)
    checkout = project_root() / "rules"
    if (checkout / "local").is_dir():
        return checkout
    return installed_rules_root()


def lock_path(rules_dir: Path | None = None) -> Path:
    return (rules_dir or default_rules_dir()) / "rules.lock"


def load_lock(rules_dir: Path | None = None) -> RulesLock:
    path = lock_path(rules_dir)
    if not path.is_file():
        return RulesLock(packs=[])
    return RulesLock.model_validate(json.loads(path.read_text(encoding="utf-8")))


def save_lock(lock: RulesLock, rules_dir: Path | None = None) -> None:
    path = lock_path(rules_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    temporary.write_text(lock.model_dump_json(indent=2, exclude_none=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def rule_files(rules_dir: Path, *, overlay: bool | None = None) -> list[Path]:
    use_overlay = _installed_overlay(rules_dir) if overlay is None else overlay
    if use_overlay:
        return _overlay_rule_files(rules_dir)
    return _checkout_rule_files(rules_dir)


def _checkout_rule_files(rules_dir: Path) -> list[Path]:
    found: list[Path] = []
    local = rules_dir / "local"
    if local.is_dir():
        _collect_rules(local, found)
    elif _same_path(rules_dir, installed_rules_root()):
        shipped = _readable_shipped_local()
        if shipped is not None:
            _collect_rules(shipped, found)
    vendor = rules_dir / "vendor"
    if vendor.is_dir():
        _collect_rules(vendor, found)
    if found:
        return found
    _collect_rules(rules_dir, found, nested=False)
    return found


def _overlay_rule_files(rules_dir: Path) -> list[Path]:
    shipped = _readable_shipped_local()
    if shipped is None:
        return []
    found: list[Path] = []
    _collect_rules(shipped, found)
    names = {path.name for path in found}
    local = rules_dir / "local"
    if local.is_dir():
        extra: list[Path] = []
        _collect_rules(local, extra)
        for path in extra:
            if path.name in names:
                continue
            found.append(path)
    vendor = rules_dir / "vendor"
    if vendor.is_dir():
        _collect_rules(vendor, found)
    return found


def shadowed_rule_lines(rules_dir: Path, *, overlay: bool | None = None) -> list[str]:
    use_overlay = _installed_overlay(rules_dir) if overlay is None else overlay
    if not use_overlay:
        return []
    shipped = _readable_shipped_local()
    local = rules_dir / "local"
    if shipped is None or not local.is_dir():
        return []
    names = {
        item.name
        for item in shipped.iterdir()
        if item.is_file() and item.suffix in {".yar", ".yara"}
    }
    extra: list[Path] = []
    _collect_rules(local, extra)
    lines: list[str] = []
    for path in extra:
        if path.name not in names:
            continue
        lines.append(f"local/{path.relative_to(local).as_posix()}: shadowed by bundled")
    return lines


def _collect_rules(folder: Path, found: list[Path], *, nested: bool = True) -> None:
    if not nested:
        found.extend(sorted(folder.glob("*.yar")))
        found.extend(sorted(folder.glob("*.yara")))
        return
    key = str(folder)
    stamp = _directory_stamp(folder)
    cached = _LISTING.get(key)
    if cached is not None and stamp is not None and cached[0] == stamp:
        found.extend(cached[1])
        return
    listing = sorted(folder.rglob("*.yar"))
    listing.extend(sorted(folder.rglob("*.yara")))
    found.extend(listing)
    if stamp is None:
        _LISTING.pop(key, None)
    else:
        _LISTING[key] = (stamp, list(listing))


def _directory_stamp(folder: Path) -> tuple[tuple[str, int], ...] | None:
    """The mtime of every directory under ``folder``, or None when one changed too recently.

    Adding, deleting, or renaming a rule file changes its directory's mtime; an edit in place
    is caught by the per-file stat in ``ruleset_digest``. Symlinked directories are followed
    so a staged vendor tree reached through a link is stamped too.
    """
    now = time.time_ns()
    rows: list[tuple[str, int]] = []
    for dirpath, dirnames, _files in os.walk(folder, followlinks=True):
        try:
            info = os.stat(dirpath)
        except OSError:
            return None
        if now - info.st_mtime_ns < _RACY_WINDOW_NS:
            return None
        rows.append((dirpath, info.st_mtime_ns))
        dirnames.sort()
    return tuple(rows)


@functools.cache
def yara_x_version() -> str:
    """The installed engine version. Looked up once: the metadata scan costs milliseconds."""
    import importlib.metadata

    return importlib.metadata.version("yara-x")


def _rule_key(path: Path, rules_dir: Path) -> str:
    # Slicing normalized strings gives relative_to's answer without building a Path per rule file,
    # and this runs for every rule file on every scanned input. Anything else takes the slow path.
    prefix = str(rules_dir)
    if not prefix.endswith(os.sep):
        prefix += os.sep
    text = str(path)
    if len(text) > len(prefix) and text.startswith(prefix):
        return text[len(prefix) :].replace(os.sep, "/")
    try:
        return path.relative_to(rules_dir).as_posix()
    except ValueError:
        shipped = _readable_shipped_local()
        if shipped is not None:
            try:
                return f"local/{path.relative_to(shipped).as_posix()}"
            except ValueError:
                pass
        return path.name


def _under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def _same_dir(one: Path, other: Path) -> bool:
    try:
        return one.resolve() == other.resolve()
    except OSError:
        return False


def is_candidate(path: Path, text: str, rules_dir: Path) -> bool:
    """A hunt-written candidate: hunt's file name, in ``<rules_dir>/local`` where hunt writes
    it, and a candidate status. The loader skips it. The same name in a vendor pack, or in a
    folder below ``local``, is a rule file like any other."""
    if HUNT_FILE.fullmatch(path.name) is None or not _same_dir(path.parent, rules_dir / "local"):
        return False
    match = _STATUS.search(text)
    return match is not None and match.group(1) == "candidate"


def compile_sources(
    rules_dir: Path, *, overlay: bool | None = None
) -> tuple[object | None, list[str], str | None, int, int]:
    """Return compiled rules, skip lines, fatal error, compiled rule count, skipped rule count."""
    rules, skipped, error, compiled, skip_count, _digest = compile_ruleset(
        rules_dir, overlay=overlay
    )
    return rules, skipped, error, compiled, skip_count


def compile_ruleset(
    rules_dir: Path, *, overlay: bool | None = None
) -> tuple[object | None, list[str], str | None, int, int, str | None]:
    """Like ``compile_sources``, plus the ruleset digest when rules were found."""
    prepared = prepare_ruleset(rules_dir, overlay=overlay)
    skipped = list(prepared.skipped)
    return (
        prepared.rules,
        skipped,
        prepared.error,
        prepared.compiled,
        len(skipped),
        prepared.digest,
    )


def prepare_ruleset(rules_dir: Path, *, overlay: bool | None = None) -> PreparedRules:
    """Return a single snapshot. Replacing the memo cannot change an in-flight scan."""
    global _MEMO
    use_overlay = _installed_overlay(rules_dir) if overlay is None else overlay
    if use_overlay and _readable_shipped_local() is None:
        return PreparedRules(None, (), "bundled rules missing", 0, None)
    try:
        import yara_x
    except ImportError:
        return PreparedRules(None, (), "yara-x missing", 0, None)

    files = rule_files(rules_dir, overlay=use_overlay)
    shadows = shadowed_rule_lines(rules_dir, overlay=use_overlay)
    try:
        installed = installed_inventory(rules_dir)
    except (OSError, ValueError) as exc:
        reason = str(exc) if str(exc) == "invalid vendor inventory" else "invalid rules.lock"
        return PreparedRules(None, tuple(shadows), reason, 0, None)
    if installed is not None:
        vendor = str(rules_dir / "vendor") + os.sep
        present = {
            text[len(vendor) :].replace(os.sep, "/")
            for text in map(str, files)
            if text.startswith(vendor) and os.path.isfile(text)
        }
        if not installed or not set(installed) <= present:
            return PreparedRules(None, tuple(shadows), "installed vendor rules missing", 0, None)
    if not files:
        if use_overlay:
            return PreparedRules(None, tuple(shadows), "bundled rules missing", 0, None)
        return PreparedRules(None, (), "no rules compiled", 0, None)
    digest = ruleset_digest(rules_dir, overlay=use_overlay, files=files, shadows=shadows)
    memo = _MEMO
    if memo is not None and memo.digest == digest:
        return memo
    good: list[tuple[Path, str]] = []
    skipped: list[str] = []
    cached = _read_cache(digest)
    if cached is not None:
        rules, skipped = cached
        good = _files_except(files, rules_dir, skipped)
        return _remember(
            digest,
            rules,
            skipped,
            _count_rules(good),
            _vendor_dirs(good, rules_dir),
            _placed_sources(good, rules_dir),
            _cached_guarded(digest, good, rules_dir),
        )

    shipped_root = _readable_shipped_local() if use_overlay else None
    causes: dict[str, str] = {}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if shipped_root is not None and _under(path, shipped_root):
                return PreparedRules(None, (), "bundled rules missing", 0, digest)
            skipped.append(f"{_rule_key(path, rules_dir)}: OSError")
            continue
        if is_candidate(path, text, rules_dir):
            continue
        try:
            _validate_one(yara_x, path, text)
        except yara_x.CompileError as exc:
            key = _rule_key(path, rules_dir)
            skipped.append(f"{key}: {exc.__class__.__name__}")
            causes[key] = _compile_cause(exc)
            continue
        good.append((path, text))
    skipped.extend(shadows)
    if not good:
        reason = "bundled rules missing" if use_overlay else "no rules compiled"
        return PreparedRules(None, tuple(skipped), reason, 0, digest)

    if _local_compile_failed(skipped):
        failures = []
        for line in filter(_local_failure, skipped):
            key, why = line.split(": ", 1)
            failures.append(key + causes.get(key, f": {why}"))
        _LOCAL_FAILURES[:] = failures
        failed = PreparedRules(None, tuple(skipped), "local rule compile failed", 0, digest)
        # The digest covers every file's bytes, so a compile error repeats for the same digest:
        # remember it, or each scan validates every file again (a pool job would spend its
        # deadline here). A file that could not be read may read on the next scan.
        if not any(line.endswith(": OSError") for line in skipped):
            _MEMO = failed
        return failed

    compiler = _rule_compiler(yara_x)
    for index, (path, text) in enumerate(good):
        compiler.new_namespace(f"gate_{index}")
        compiler.add_source(text, origin=path.name)
    rules = compiler.build()
    _write_cache(digest, rules, skipped)
    return _remember(
        digest,
        rules,
        skipped,
        _count_rules(good),
        _vendor_dirs(good, rules_dir),
        _placed_sources(good, rules_dir),
        GuardedRules(*_build_guarded(digest, good, rules_dir)),
    )


def _remember(
    digest: str,
    rules: object,
    skipped: list[str],
    compiled: int,
    vendor_dirs: dict[str, str],
    placed: dict[str, tuple[str, frozenset[str]]],
    guarded: "GuardedRules",
) -> PreparedRules:
    global _MEMO
    result = PreparedRules(
        rules,
        tuple(skipped),
        None,
        compiled,
        digest,
        types.MappingProxyType(vendor_dirs),
        types.MappingProxyType(placed),
        guarded,
    )
    _MEMO = result
    return result


def guarded_ruleset(digest: str | None) -> tuple[object | None, list[str]]:
    """The ruleset ``compile_ruleset`` just returned, with a match-cap guard per rule file.

    YARA-X stops recording a string after ``MATCH_LIMIT`` matches and says nothing, so a rule
    that needs a later match can pass a file it would hold. The Python binding shows strings
    only for rules that matched, so a full list in a rule that did not match is invisible.
    Each guard is a private rule with a copy of one rule's strings, in its own namespace, that
    logs ``GUARD_LOG_PREFIX`` for every one of its lists at the scan's limit. Private, so YARA-X
    builds no match objects for it, and an identical string is searched once for both rules.
    Second, the files that have no guard: their source did not format or the copy did not
    compile. Those load as before and are counted in the report.

    In this ruleset a bundled rule that reads where its matches lie is private too, behind a
    public rule of its name without strings (``hidden_source``), so a file that repeats one of
    its strings a million times costs no match objects either.
    """
    held = guarded_rules(digest)
    if held is None:
        return None, []
    return held.rules(), list(held.unguarded)


def guarded_rules(digest: str | None) -> "GuardedRules | None":
    """The same ruleset, not yet read from the cache: ``rules()`` reads it when first called."""
    memo = _MEMO
    return memo.guard if memo is not None and memo.digest == digest else None


def last_unguarded() -> list[str]:
    """The unguarded files of the ruleset ``compile_ruleset`` compiled last in this process."""
    memo = _MEMO
    if memo is not None and memo.guard is not None:
        return list(memo.guard.unguarded)
    return []


class GuardedRules:
    """A guarded ruleset and its unguarded files, with the ruleset read on first use.

    Only a view of ``MATCH_LIMIT`` bytes or more is scanned with the guarded ruleset, and
    reading it from the cache costs as much as reading the ruleset itself (about 65 ms each
    for the 89 bundled rules). A process that scans a search snippet or a page never needs
    it, so the cached copy is read when a scan first asks. The list of unguarded files is a
    few bytes beside it and is read at once, because every report counts it.
    """

    def __init__(
        self,
        rules: object | None,
        unguarded: list[str],
        load: Callable[[], tuple[object | None, list[str]]] | None = None,
    ) -> None:
        self.unguarded = list(unguarded)
        self._rules = rules
        self._load = load
        self._lock = threading.Lock()

    def rules(self) -> object | None:
        with self._lock:
            if self._load is not None:
                # A cached copy that no longer reads is built again, and the build says
                # afresh which files have no guard.
                self._rules, unguarded = self._load()
                self.unguarded = list(unguarded)
                self._load = None
            return self._rules


def guard_source(text: str) -> str | None:
    """The guard rules for one rule file, "" when no rule has strings, None when not built.

    The file is formatted by YARA-X's own formatter, which writes a rule header at column 0,
    ``  strings:`` and ``  condition:`` on their own lines, and the closing brace at column 0.
    Comments are blanked first (a pack can hold whole rules inside ``/* */``), and each rule's
    strings section is copied from what is left.
    """
    import yara_x

    out = io.StringIO()
    try:
        yara_x.Formatter().format(io.StringIO(text), out)
        formatted = _blank_comments(out.getvalue())
    except Exception:
        # Any formatter failure leaves the file unguarded.
        return None
    found: list[tuple[str, list[str]]] = []
    headers = 0
    name: str | None = None
    section: str | None = None
    body: list[str] = []
    condition: list[str] = []
    for line in formatted.split("\n"):
        head = _GUARD_HEAD.match(line)
        if head is not None:
            if name is not None:
                return None
            headers += 1
            name, section, body, condition = head.group(1), None, [], []
            continue
        if name is None:
            continue
        if line.rstrip() == "}":
            strings = _counted_strings(body, "\n".join(condition))
            if strings:
                found.append((name, strings))
            name = None
            continue
        if line.rstrip() in ("  meta:", "  strings:", "  condition:"):
            section = line.strip().rstrip(":")
            continue
        if section == "strings":
            body.append(line)
        elif section == "condition":
            condition.append(line)
    # Every rule the formatted text names must have been read as one.
    if name is not None or headers != len(_RULE_NAME.findall(formatted)):
        return None
    if not found:
        return ""
    parts = ['import "console"\n']
    for rule_name, strings in found:
        joined = "\n".join(strings).rstrip()
        parts.append(
            f"private rule {rule_name}__match_cap {{\n  strings:\n{joined}\n  condition:\n"
            "    for all of them : (\n"
            "      # < yara_gate_match_limit or\n"
            f'      console.log("{GUARD_LOG_PREFIX}{rule_name} ", #)\n'
            "    )\n}\n"
        )
    return "".join(parts)


# A string definition as the formatter writes it; the lines after it, to the next one, are its
# continuation (a hex string can span lines).
_STRING_DEFINITION = re.compile(r"^    \$(\w*)\s*=")
# A count, offset, or length of a named string: #x, @x[i], !x[i]. Not != or a bare $x.
_NAMED_READ = re.compile(r"(?<![\w$#@!])[#@!]([A-Za-z0-9_]+)")
# A named string placed by `at` or `in`.
_NAMED_PLACED = re.compile(r"\$([A-Za-z0-9_]+)\s+(?:at|in)\b")
# Reads that do not name one string: # or @ or ! of the string a `for ... of` binds, `$ at`,
# `$ in`, and `N of (...) in` or `at`. Each guards every string of the rule.
_ANONYMOUS_READ = re.compile(
    r"(?<![\w$#@!])[#@!](?![A-Za-z0-9_=])|\$\s+(?:at|in)\b|\bof\b[^:]*?\)\s*(?:at|in)\b"
    r"|\bof\s+them\s+(?:at|in)\b"
)


def _counted_strings(body: list[str], condition: str) -> list[str]:
    """The definitions in ``body`` whose count or place ``condition`` reads.

    A list YARA-X stops filling still holds the first match, so ``$x`` and ``any of them``
    keep their value; only a count, an offset, or a length can change. Guarding only those
    strings keeps a guard from making YARA-X verify every match of a string the rule tests for
    presence alone, which cost 40% more on a flooded file. A read the patterns above do not
    name a string for guards them all.
    """
    everything = _ANONYMOUS_READ.search(condition) is not None
    wanted = set(_NAMED_READ.findall(condition)) | set(_NAMED_PLACED.findall(condition))
    kept: list[str] = []
    keep = False
    for line in body:
        start = _STRING_DEFINITION.match(line)
        if start is not None:
            keep = everything or start.group(1) in wanted
        if keep:
            kept.append(line)
    return kept


def _blank_comments(text: str) -> str:
    """YARA source with every comment replaced by spaces, newlines kept.

    Text and regex literals are left as they are, so a ``//`` in a URL or a ``/*`` in a regex
    stays. A regex starts only after ``=`` (a string definition) or ``matches``; any other
    ``/`` is division.
    """
    out = list(text)
    index, size = 0, len(text)
    previous = ""
    while index < size:
        char = text[index]
        pair = text[index : index + 2]
        if pair == "//":
            end = text.find("\n", index)
            end = size if end < 0 else end
            out[index:end] = " " * (end - index)
            index = end
            continue
        if pair == "/*":
            end = text.find("*/", index + 2)
            end = size if end < 0 else end + 2
            out[index:end] = [c if c == "\n" else " " for c in text[index:end]]
            index = end
            continue
        if char == '"' or (char == "/" and previous in ("=", "matches")):
            index += 1
            while index < size and text[index] not in (char, "\n"):
                index += 2 if text[index] == "\\" else 1
            index += 1
            previous = char
            continue
        if char.isalnum() or char == "_":
            end = index
            while end < size and (text[end].isalnum() or text[end] == "_"):
                end += 1
            previous = text[index:end]
            index = end
            continue
        if not char.isspace():
            previous = char
        index += 1
    return "".join(out)


def _build_guarded(
    digest: str, good: list[tuple[Path, str]], rules_dir: Path
) -> tuple[object | None, list[str]]:
    """Compile the rules in ``good`` again, each file followed by its guard (see above)."""
    import yara_x

    guards = [guard_source(text) for _path, text in good]
    hidden = _hidden_sources(yara_x, good, rules_dir)
    rules = _compile_guarded(yara_x, good, guards, hidden)
    if rules is None:
        # One guard does not compile: find which, alone, and build without them.
        for index, (path, _text) in enumerate(good):
            guard = guards[index]
            if guard:
                try:
                    _validate_one(yara_x, path, guard)
                except yara_x.CompileError:
                    guards[index] = None
        rules = _compile_guarded(yara_x, good, guards, hidden)
    if rules is None:
        return None, [_rule_key(path, rules_dir) for path, _text in good]
    unguarded = [
        _rule_key(path, rules_dir)
        for (path, _text), guard in zip(good, guards, strict=True)
        if guard is None
    ]
    _write_guard_cache(digest, rules, unguarded)
    return rules, unguarded


def _rule_blocks(text: str) -> list[tuple[str, int, int, int]] | None:
    """Each rule of a bundled file: its name, where it starts, its opening brace, its end.

    Bundled rules are written with the header at column 0 and the closing brace alone at
    column 0. None when a rule is not written that way, a tagged rule included.
    """
    blocks: list[tuple[str, int, int, int]] = []
    for start in _RULE_START.finditer(text):
        line_end = text.find("\n", start.start())
        brace = text.find("{", start.end(), line_end if line_end >= 0 else len(text))
        end = text.find("\n}", start.end())
        if brace < 0 or end < 0 or text[start.end() : brace].strip():
            return None
        blocks.append((start.group(1), start.start(), brace, end + 2))
    return blocks


def hidden_source(text: str, names: frozenset[str]) -> str | None:
    """``text`` with each rule in ``names`` made private behind a public rule of its name.

    YARA-X's Python binding builds an object for every match of every string of a public
    rule that matched. A rule that places one string after another has strings a file can
    repeat a million times, and those objects were two thirds of the scan's memory on such a
    file. The private copy keeps the strings and the condition; the public rule keeps the
    name and the metadata and has no strings, so the scanner locates its match with
    ``locating_source`` instead. Another rule's reference to the name still resolves. None
    when the file is not written the way bundled rules are.
    """
    blocks = _rule_blocks(text)
    if blocks is None:
        return None
    out: list[str] = []
    last = 0
    for name, start, brace, end in blocks:
        head = text[start:brace]
        if name not in names or head.split("rule", 1)[0].strip():
            # Not placed, or already private or global.
            continue
        body = text[brace + 1 : end - 1]
        section = _RULE_SECTION.search(body)
        if section is None:
            return None
        out.append(text[last:start])
        out.append(f"private rule {name}{HIDDEN_SUFFIX} {{{body}}}\n")
        out.append(
            f"{head}{{{body[: section.start()]}    condition:\n        {name}{HIDDEN_SUFFIX}\n}}"
        )
        last = end
    out.append(text[last:])
    return "".join(out)


def locating_source(text: str) -> str | None:
    """``text`` with the condition of every rule that has strings replaced by ``any of them``.

    Scanned with a small match limit it gives the first matches of each string of a rule
    that ``hidden_source`` left without strings, at a bounded cost.
    """
    blocks = _rule_blocks(text)
    if blocks is None:
        return None
    out: list[str] = []
    last = 0
    for _name, _start, brace, end in blocks:
        body = text[brace + 1 : end - 1]
        sections = [m for m in _RULE_SECTION.finditer(body)]
        if not any(m.group(1) == "strings" for m in sections):
            continue
        condition = next((m for m in sections if m.group(1) == "condition"), None)
        if condition is None:
            return None
        out.append(text[last : brace + 1 + condition.end()])
        out.append("\n        any of them\n")
        last = end - 1
    out.append(text[last:])
    return "".join(out)


def _hidden_sources(yara_x: Any, good: list[tuple[Path, str]], rules_dir: Path) -> dict[int, str]:
    """The bundled files of ``good`` that compile with their placed rules hidden, by index."""
    from .heuristics import CONTROL_BYTES_RULES

    hidden: dict[int, str] = {}
    for namespace, (text, names) in _placed_sources(good, rules_dir).items():
        index = int(namespace.removeprefix("gate_"))
        changed = hidden_source(text, names - CONTROL_BYTES_RULES)
        if changed is None or changed == text:
            continue
        try:
            _validate_one(yara_x, good[index][0], changed)
        except yara_x.CompileError:
            continue
        hidden[index] = changed
    return hidden


def _compile_guarded(
    yara_x: Any,
    good: list[tuple[Path, str]],
    guards: list[str | None],
    hidden: dict[int, str] | None = None,
) -> object | None:
    compiler = _rule_compiler(yara_x)
    try:
        for index, ((path, text), guard) in enumerate(zip(good, guards, strict=True)):
            compiler.new_namespace(f"gate_{index}")
            compiler.add_source((hidden or {}).get(index, text), origin=path.name)
            if guard:
                compiler.new_namespace(f"gate_{index}_cap")
                compiler.add_source(guard, origin=path.name)
        built: object = compiler.build()
        return built
    except yara_x.CompileError:
        return None


def _cached_guarded(digest: str, good: list[tuple[Path, str]], rules_dir: Path) -> GuardedRules:
    """The guarded ruleset for a cached ruleset: read later when cached whole, else built now."""
    cache = _user_cache_dir()
    try:
        text = (cache / f"{digest}.unguarded{_GUARD_FORMAT}").read_text(encoding="utf-8")
        cached = (cache / f"{digest}.guard{_GUARD_FORMAT}.yarc").is_file()
    except (OSError, ValueError):
        cached = False
    if not cached:
        return GuardedRules(*_build_guarded(digest, good, rules_dir))
    unguarded = [line for line in text.splitlines() if line]

    def load() -> tuple[object | None, list[str]]:
        rules = _read_guard_cache(digest)
        if rules is None:
            return _build_guarded(digest, good, rules_dir)
        return rules, unguarded

    return GuardedRules(None, unguarded, load)


def _read_guard_cache(digest: str) -> object | None:
    import yara_x

    try:
        with (_user_cache_dir() / f"{digest}.guard{_GUARD_FORMAT}.yarc").open("rb") as handle:
            rules: object = yara_x.Rules.deserialize_from(handle)
    except (OSError, ValueError):
        return None
    return rules


def _write_guard_cache(digest: str, rules: Any, unguarded: list[str]) -> None:
    try:
        cache = _user_cache_dir()
        cache.mkdir(parents=True, exist_ok=True)
        token = secrets.token_hex(4)
        list_tmp = cache / f".{digest}.{token}.unguarded{_GUARD_FORMAT}.tmp"
        list_tmp.write_text("\n".join(unguarded) + "\n", encoding="utf-8")
        os.replace(list_tmp, cache / f"{digest}.unguarded{_GUARD_FORMAT}")
        rules_tmp = cache / f".{digest}.{token}.guard{_GUARD_FORMAT}.yarc.tmp"
        with rules_tmp.open("wb") as handle:
            serialize = rules.serialize_into
            serialize(handle)
        os.replace(rules_tmp, cache / f"{digest}.guard{_GUARD_FORMAT}.yarc")
    except OSError:
        return


def _placed_sources(
    good: list[tuple[Path, str]], rules_dir: Path
) -> dict[str, tuple[str, frozenset[str]]]:
    """Each non-vendor file with a rule whose condition reads a match's place, by namespace."""
    placed: dict[str, tuple[str, frozenset[str]]] = {}
    for index, (path, text) in enumerate(good):
        if _rule_key(path, rules_dir).startswith("vendor/"):
            continue
        source = _strip_comments(text)
        starts = list(_RULE_START.finditer(source))
        names = set()
        for number, start in enumerate(starts):
            end = starts[number + 1].start() if number + 1 < len(starts) else len(source)
            body = source[start.end() : end]
            if "condition:" in body and _PLACEMENT.search(body.split("condition:", 1)[1]):
                names.add(start.group(1))
        if names:
            placed[f"gate_{index}"] = (text, frozenset(names))
    return placed


def _strip_comments(text: str) -> str:
    """YARA source with // line comments removed, so a comment's words are not read as code."""
    return re.sub(r"//[^\n]*", "", text)


def placed_rule_sources(digest: str | None) -> dict[str, tuple[str, frozenset[str]]]:
    """The placement-reading files of the ruleset ``compile_ruleset`` just returned."""
    memo = _MEMO
    return dict(memo.placed) if memo is not None and memo.digest == digest else {}


def _vendor_dirs(good: list[tuple[Path, str]], rules_dir: Path) -> dict[str, str]:
    """Map each vendor file's namespace to its pack directory, in compile order (gate_<index>)."""
    dirs: dict[str, str] = {}
    for index, (path, _text) in enumerate(good):
        parts = _rule_key(path, rules_dir).split("/")
        if len(parts) > 2 and parts[0] == "vendor":
            dirs[f"gate_{index}"] = parts[1]
    return dirs


def vendor_namespace_dirs(digest: str | None) -> dict[str, str]:
    """The namespace-to-pack-directory map of the ruleset ``compile_ruleset`` just returned.

    Empty when that ruleset is no longer the remembered one, so no override applies and every
    vendor match keeps its default ``block``.
    """
    memo = _MEMO
    return dict(memo.vendor_dirs) if memo is not None and memo.digest == digest else {}


def promote(rule_id: str, rules_dir: Path | None = None) -> Path:
    root = rules_dir or default_rules_dir()
    target = _find_hunt_rule(root, rule_id)
    text = target.read_text(encoding="utf-8")
    if 'status = "candidate"' not in text and 'status = "promoted"' not in text:
        raise ValueError(f"{target.name} is not a hunt rule")
    updated = text.replace('status = "candidate"', 'status = "promoted"', 1)
    updated = re.sub(
        r'verdict_on_match\s*=\s*"(note|advisory|block)"',
        'verdict_on_match = "block"',
        updated,
        count=1,
    )
    import yara_x

    _validate_one(yara_x, target, updated)
    target.write_text(updated, encoding="utf-8")
    _clear_cache(root)
    return target


def update_packs(rules_dir: Path | None = None, *, transport: Transport | None = None) -> RulesLock:
    """Resolve current pins, then swap vendor only after the new tree compiles."""
    root = rules_dir or default_rules_dir()
    staging = _staging_dir(root)
    try:
        packs = [
            _fetch_forge(staging, transport=transport),
            _fetch_git(
                "signature-base",
                "Neo23x0/signature-base",
                "yara",
                staging,
                transport=transport,
            ),
            _fetch_git(
                "elastic",
                "elastic/protections-artifacts",
                "yara",
                staging,
                transport=transport,
            ),
        ]
        _validate_staged(root, staging)
        lock = RulesLock(packs=packs)
        _swap_vendor(root, staging, lock)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _clear_cache(root)
    return lock


def install_packs(
    rules_dir: Path | None = None, *, transport: Transport | None = None
) -> RulesLock:
    """Download the locked URLs and keep the old vendor tree if any check fails."""
    root = rules_dir or default_rules_dir()
    lock = lock_for_install(root)
    if not lock.packs:
        raise ValueError("rules.lock has no packs")
    for pack in lock.packs:
        _validate_pack_name(pack.name)
    staging = _staging_dir(root)
    try:
        for pack in lock.packs:
            blob = _bytes(pack.url, transport=transport)
            digest = hashlib.sha256(blob).hexdigest()
            if digest != pack.sha256:
                raise RuleIntegrityError(f"sha256 mismatch for {pack.name}")
            _extract_locked(pack, blob, staging)
        _validate_staged(root, staging)
        _swap_vendor(root, staging, lock)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _clear_cache(root)
    return lock


def _fetch_forge(vendor: Path, *, transport: Transport | None = None) -> PackPin:
    meta = _json(
        "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest",
        transport=transport,
    )
    try:
        tag = str(meta["tag_name"])
        asset = next(item for item in meta["assets"] if item["name"] == "yara-forge-rules-core.zip")
        url = str(asset["browser_download_url"])
    except (KeyError, StopIteration, TypeError):
        raise RuleDownloadError("yara-forge release has no yara-forge-rules-core.zip") from None
    blob = _bytes(url, transport=transport)
    digest = hashlib.sha256(blob).hexdigest()
    _extract_zip(blob, vendor / "yara-forge")
    return PackPin(name="yara-forge-core", url=url, pin=tag, sha256=digest)


def _fetch_git(
    name: str,
    repo: str,
    subpath: str,
    vendor: Path,
    *,
    transport: Transport | None = None,
) -> PackPin:
    description = _json(f"https://api.github.com/repos/{repo}", transport=transport)
    commit_url = f"https://api.github.com/repos/{repo}/commits/"
    try:
        commit = _json(commit_url + str(description["default_branch"]), transport=transport)
        sha = str(commit["sha"])
    except (KeyError, TypeError):
        raise RuleDownloadError(f"unexpected commit data for {repo}") from None
    # The pin becomes part of the download URL; accept only a full commit id.
    if _COMMIT_SHA.fullmatch(sha) is None:
        raise RuleDownloadError(f"unexpected commit data for {repo}")
    url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
    blob = _bytes(url, transport=transport)
    digest = hashlib.sha256(blob).hexdigest()
    _extract_tar(blob, vendor / name, subpath)
    return PackPin(name=name, url=url, pin=sha, sha256=digest)


def _extract_locked(pack: PackPin, blob: bytes, vendor: Path) -> None:
    _validate_pack_name(pack.name)
    if pack.name == "yara-forge-core" or blob.startswith(b"PK"):
        _extract_zip(blob, vendor / "yara-forge")
        return
    _extract_tar(blob, vendor / pack.name, "yara")


class _ExtractBudget:
    """Counts one pack's extracted files and bytes, and the names already written."""

    def __init__(self) -> None:
        self.files = 0
        self.bytes = 0
        self.written: set[Path] = set()

    def admit(self, target: Path, size: int) -> None:
        if target in self.written:
            # Two members would land on one path; the second must not silently replace the first.
            raise RuleDownloadError(f"vendor archive has two members at {target.name}")
        self.files += 1
        self.bytes += max(size, 0)
        if self.files > _VENDOR_MAX_FILES:
            raise RuleDownloadError(f"vendor archive exceeds {_VENDOR_MAX_FILES} rule files")
        if self.bytes > _VENDOR_MAX_BYTES:
            raise RuleDownloadError("vendor archive expands past the download cap")
        self.written.add(target)


def _bounded_read(handle: IO[bytes], declared: int) -> bytes:
    """Read a member, refusing one that yields more than its declared size."""
    data = handle.read(declared + 1)
    if len(data) > declared:
        raise RuleDownloadError("vendor archive member is larger than declared")
    return data


def _extract_zip(blob: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    budget = _ExtractBudget()
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for info in archive.infolist():
            if info.is_dir() or not info.filename.endswith((".yar", ".yara")):
                continue
            # The flat layout keeps rule keys and override packs stable; a collision is refused.
            target = dest / Path(info.filename).name
            budget.admit(target, info.file_size)
            with archive.open(info) as member:
                target.write_bytes(_bounded_read(member, info.file_size))


def _extract_tar(blob: bytes, dest: Path, subpath: str) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    budget = _ExtractBudget()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            target = _vendor_member(dest, member.name, subpath)
            if target is None:
                continue
            budget.admit(target, member.size)
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(_bounded_read(extracted, member.size))


def _vendor_member(dest: Path, member_name: str, subpath: str) -> Path | None:
    """Return a path inside dest, or None when the tar member escapes it."""
    parts = Path(member_name).parts
    if subpath not in parts or not member_name.endswith((".yar", ".yara")):
        return None
    relative = Path(*parts[parts.index(subpath) + 1 :])
    if not relative.parts or relative.is_absolute() or ".." in relative.parts:
        return None
    root = dest.resolve()
    target = (dest / relative).resolve()
    if target != root and root not in target.parents:
        return None
    return dest / relative


def _json(url: str, *, transport: Transport | None = None) -> dict[str, Any]:
    payload = _bytes(url, transport=transport)
    parsed = json.loads(payload.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"unexpected payload from {url}")
    return parsed


def _allowed_url(url: str) -> str:
    """Allow only https URLs on the GitHub hosts used for metadata and pack bytes."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if parsed.scheme != "https" or host not in _ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError("refusing rule URL")
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("refusing rule URL")
    return url


@functools.cache
def _redirect_handler() -> type:
    """The redirect handler class. urllib.request and http.client load only when a download runs."""
    import urllib.request
    from http.client import HTTPMessage
    from typing import IO

    class _PinnedRedirect(urllib.request.HTTPRedirectHandler):
        """Re-check every redirect hop against the host allowlist."""

        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: IO[bytes],
            code: int,
            msg: str,
            headers: HTTPMessage,
            newurl: str,
        ) -> urllib.request.Request | None:
            joined = urllib.parse.urljoin(req.full_url, newurl)
            _allowed_url(joined)
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
            if new is None:
                return None
            old_host = urllib.parse.urlparse(req.full_url).hostname
            new_host = urllib.parse.urlparse(new.full_url).hostname
            if new_host != old_host:
                new.headers.pop("Authorization", None)
                new.unredirected_hdrs.pop("Authorization", None)
            elif new_host == "api.github.com":
                token = req.get_header("Authorization")
                if token and not new.has_header("Authorization"):
                    new.add_unredirected_header("Authorization", token)
            return new

    return _PinnedRedirect


def _github_token(url: str) -> str | None:
    if urllib.parse.urlparse(url).hostname != "api.github.com":
        return None
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def _format_reset(value: str | None) -> str:
    if value is None or not str(value).isdigit():
        return "unknown"
    when = datetime.fromtimestamp(int(value)).astimezone()
    zone = when.tzname() or when.strftime("%z")
    return f"{when.strftime('%Y-%m-%d %H:%M:%S')} {zone}"


def _download_http_error(url: str, exc: urllib.error.HTTPError) -> RuleDownloadError:
    code = int(exc.code)
    host = urllib.parse.urlparse(url).hostname or ""
    headers = exc.headers
    remaining = headers.get("X-RateLimit-Remaining") if headers is not None else None
    if code in {403, 429} and str(remaining) == "0":
        reset = headers.get("X-RateLimit-Reset") if headers is not None else None
        when = _format_reset(None if reset is None else str(reset))
        return RuleDownloadError(f"rate limited by api.github.com until {when}; set GITHUB_TOKEN")
    if code == 404:
        return RuleDownloadError(f"not found: {url}")
    return RuleDownloadError(f"HTTP {code} from {host}")


# The installed vendor inventory lives beside vendor/, not in rules.lock: an install in a
# checkout must not rewrite a tracked file. A lock that still carries the legacy field is read.
INVENTORY_NAME = "vendor.installed.json"
OVERRIDES_NAME = "vendor-overrides.json"
_OVERRIDE_ACTIONS = frozenset({"skip", "note", "advisory"})
_OVERRIDE_KEYS = frozenset({"rule", "pack", "action", "reviewed", "reason"})
_OVERRIDES_MEMO: dict[tuple[str, int, int], dict[tuple[str, str], str]] = {}
# A lock pack name whose files install under a different vendor/ directory.
_PACK_DIRS = {"yara-forge-core": "yara-forge"}


def vendor_pack_dir(pack: str) -> str:
    """The vendor/ subdirectory that a rules.lock pack installs into."""
    return _PACK_DIRS.get(pack, pack)


def installed_inventory(rules_dir: Path) -> list[str] | None:
    """The vendor files the last successful install recorded, or None when none was recorded.

    Raises ValueError when the inventory or the lock is malformed.
    """
    path = rules_dir / INVENTORY_NAME
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return load_lock(rules_dir).installed_vendor_files
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("invalid vendor inventory") from None
    files = data.get("installed_vendor_files") if isinstance(data, dict) else None
    if not isinstance(files, list) or not all(isinstance(item, str) for item in files):
        raise ValueError("invalid vendor inventory")
    return files


def vendor_installed(root: Path) -> bool:
    """Check recorded vendor files, treating an unreadable inventory as absent.

    Errors checking the files propagate so setup does not download on a denied stat.
    """
    try:
        installed = installed_inventory(root)
    except (OSError, ValueError):
        return False
    if not installed:
        return False
    vendor = root / "vendor"
    return all((vendor / name).is_file() for name in installed)


def _write_inventory(root: Path, files: list[str]) -> None:
    path = root / INVENTORY_NAME
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    payload = json.dumps({"installed_vendor_files": files}, indent=2) + "\n"
    temporary.write_text(payload, encoding="utf-8")
    os.replace(temporary, path)


def vendor_overrides_path() -> Path:
    """The reviewed vendor-override list shipped in the wheel, else the checkout copy."""
    packaged = Path(__file__).resolve().parent / "bundled_rules" / OVERRIDES_NAME
    if packaged.is_file():
        return packaged
    return project_root() / "rules" / OVERRIDES_NAME


def vendor_overrides() -> dict[tuple[str, str], str]:
    """Map (vendor pack directory, rule identifier) to ``skip``, ``note``, or ``advisory``.

    Only a match whose rule declares no ``verdict_on_match`` and was loaded from that pack's
    directory under ``vendor/`` is affected; a same-named rule in another pack, or outside
    ``vendor/``, still blocks. A missing file means no override, so every vendor match stays
    ``block``. Raises ValueError on a malformed file, which a scan reports as incomplete.
    """
    path = vendor_overrides_path()
    try:
        stat_result = path.stat()
    except FileNotFoundError:
        return {}
    key = (str(path), stat_result.st_mtime_ns, stat_result.st_size)
    cached = _OVERRIDES_MEMO.get(key)
    if cached is not None:
        return cached
    parsed = parse_vendor_overrides(path.read_bytes())
    _OVERRIDES_MEMO.clear()
    _OVERRIDES_MEMO[key] = parsed
    return parsed


def parse_vendor_overrides(raw: bytes) -> dict[tuple[str, str], str]:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("invalid vendor-overrides.json") from None
    entries = (
        data.get("overrides") if isinstance(data, dict) and set(data) == {"overrides"} else None
    )
    if not isinstance(entries, list):
        raise ValueError("invalid vendor-overrides.json")
    actions: dict[tuple[str, str], str] = {}
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or set(entry) != _OVERRIDE_KEYS
            or not all(isinstance(entry[name], str) and entry[name] for name in _OVERRIDE_KEYS)
            or entry["action"] not in _OVERRIDE_ACTIONS
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", entry["rule"]) is None
            or re.fullmatch(r"[a-z0-9][a-z0-9._-]*", entry["pack"]) is None
        ):
            raise ValueError("invalid vendor-overrides.json")
        key = (vendor_pack_dir(entry["pack"]), entry["rule"])
        if key in actions:
            raise ValueError("invalid vendor-overrides.json")
        actions[key] = entry["action"]
    return actions


def bundled_lock_path() -> Path | None:
    packaged = Path(__file__).resolve().parent / "bundled_rules" / "rules.lock"
    if packaged.is_file():
        return packaged
    checkout = project_root() / "rules" / "rules.lock"
    if checkout.is_file():
        return checkout
    return None


def lock_for_install(root: Path) -> RulesLock:
    """The root's rules.lock, else the packaged lock an installed copy downloads from."""
    if (root / "rules.lock").is_file():
        return load_lock(root)
    bundled = bundled_lock_path()
    if bundled is None:
        return RulesLock(packs=[])
    return RulesLock.model_validate(json.loads(bundled.read_text(encoding="utf-8")))


def _bytes(url: str, *, transport: Transport | None = None) -> bytes:
    clean = _allowed_url(url)
    if transport is not None:
        body = transport(clean)
    else:
        import urllib.request

        # An empty proxy map stops HTTP_PROXY from sending this call elsewhere.
        request = urllib.request.Request(clean)  # noqa: S310
        request.add_unredirected_header("User-Agent", "yara-gate")
        request.add_unredirected_header("Accept", "application/vnd.github+json")
        token = _github_token(clean)
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
        opener = urllib.request.build_opener(_redirect_handler(), urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=180) as response:
                body = _read_capped(response)
        except urllib.error.HTTPError as exc:
            raise _download_http_error(clean, exc) from None
        except (urllib.error.URLError, TimeoutError):
            raise RuleDownloadError("network unreachable") from None
    if not isinstance(body, bytes):
        raise TypeError("rule download was not bytes")
    if len(body) > _DOWNLOAD_CAP:
        raise ValueError("download exceeds cap")
    return body


def _read_capped(response: object) -> bytes:
    read = getattr(response, "read", None)
    if not callable(read):
        raise TypeError("rule download was not bytes")
    chunks: list[bytes] = []
    total = 0
    while total <= _DOWNLOAD_CAP:
        block = read(1024 * 1024)
        if not isinstance(block, bytes):
            raise TypeError("rule download was not bytes")
        if not block:
            return b"".join(chunks)
        total += len(block)
        if total > _DOWNLOAD_CAP:
            raise ValueError("download exceeds cap")
        chunks.append(block)
    raise ValueError("download exceeds cap")


def _staging_dir(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    staging = root / f".staging-{secrets.token_hex(4)}"
    staging.mkdir()
    return staging


def _validate_staged(root: Path, staging: Path) -> None:
    check = root / f".check-{secrets.token_hex(4)}"
    check.mkdir()
    try:
        local = root / "local"
        if local.is_dir():
            os.symlink(local, check / "local", target_is_directory=True)
        os.symlink(staging, check / "vendor", target_is_directory=True)
        _compiled, skipped, error, _count, _skip = compile_sources(
            check, overlay=_installed_overlay(root)
        )
        if error:
            raise ValueError(error)
        _write_skipped(staging, skipped)
    finally:
        if check.exists():
            # The vendor entry is a symlink. Remove it before deleting the check dir.
            vendor_link = check / "vendor"
            if vendor_link.is_symlink():
                vendor_link.unlink()
            local_link = check / "local"
            if local_link.is_symlink():
                local_link.unlink()
            shutil.rmtree(check)


def _swap_vendor(root: Path, staging: Path, lock: RulesLock) -> None:
    files: list[Path] = []
    _collect_rules(staging, files)
    if not files:
        raise ValueError("no vendor rule files")
    inventory = sorted(path.relative_to(staging).as_posix() for path in files)
    # The lock keeps only the pins; the inventory goes to the untracked file beside vendor/.
    lock.installed_vendor_files = None
    inventory_path = root / INVENTORY_NAME
    previous_inventory = inventory_path.read_bytes() if inventory_path.is_file() else None
    vendor = root / "vendor"
    old = root / f".vendor-old-{secrets.token_hex(4)}"
    moved = False
    installed = False
    recorded = False
    try:
        if vendor.exists():
            os.rename(vendor, old)
            moved = True
        os.rename(staging, vendor)
        installed = True
        _write_inventory(root, inventory)
        recorded = True
        save_lock(lock, root)
    except Exception:
        if recorded:
            if previous_inventory is None:
                inventory_path.unlink(missing_ok=True)
            else:
                inventory_path.write_bytes(previous_inventory)
        if installed:
            shutil.rmtree(vendor, ignore_errors=True)
        if moved and old.exists() and not vendor.exists():
            os.rename(old, vendor)
        raise
    if moved and old.exists():
        # The tree and lock are committed; backup cleanup must not roll them back.
        shutil.rmtree(old, ignore_errors=True)


def define_scan_globals(compiler: Any) -> None:
    """Declare the globals the scanner sets per buffer; their values here are compile defaults."""
    compiler.define_global("yara_gate_ext", "bin")
    # The scanned file's or member's final name component, lowercased (".envrc").
    compiler.define_global("yara_gate_name", "")
    # True when the buffer sniffs as text. The Unicode-control rules read it: their byte
    # sequences occur by chance in compressed or random data, where they mean nothing.
    compiler.define_global("yara_gate_text", True)
    # Base64 runs are found by the scanner with a linear regex and passed in: a 400-character
    # class pattern has no atom, so YARA-X verified it at every offset (about 5 s per MB).
    compiler.define_global("yara_gate_b64_blob", False)
    compiler.define_global("yara_gate_b64_exe", False)
    compiler.define_global("yara_gate_svg_scope_proven", False)
    # The scanner's per-string match limit for this scan, which the match-cap guards read.
    compiler.define_global("yara_gate_match_limit", MATCH_LIMIT)


def compile_source(text: str) -> Any:
    """One rule file compiled alone, with the scan globals declared, as the loader checks it."""
    import yara_x

    compiler = _rule_compiler(yara_x)
    compiler.add_source(text)
    return compiler.build()


def _validate_one(yara_x: Any, path: Path, text: str) -> None:
    compiler = _rule_compiler(yara_x)
    compiler.add_source(text, origin=path.name)
    compiler.build()


def _rule_compiler(yara_x: Any) -> Any:
    compiler = yara_x.Compiler(relaxed_re_syntax=True)
    # Every loaded rule must come from a file the ruleset digest covers.
    compiler.enable_includes(False)
    define_scan_globals(compiler)
    return compiler


def _local_compile_failed(skipped: list[str]) -> bool:
    return any(_local_failure(line) for line in skipped)


def _local_failure(line: str) -> bool:
    return not (line.startswith("vendor/") or line.endswith(": shadowed by bundled"))


def _compile_cause(exc: Exception) -> str:
    """`` line 6: E009 unknown identifier `filename``` from a YARA-X compile error, or the type."""
    text = str(exc)
    code = _ERROR_CODE.search(text)
    if code is None:
        return f": {exc.__class__.__name__}"
    place = _ERROR_LINE.search(text)
    where = f" line {place.group(1)}" if place else ""
    return f"{where}: {code.group(1)} {code.group(2)}"


def last_local_failures() -> list[str]:
    """Each non-vendor file that stopped the last failed compile in this process, with why.

    ``local/legacy.yar line 6: E009 unknown identifier `filename``` for a rule that does not
    compile, ``local/x.yar: OSError`` for one that could not be read.
    """
    return list(_LOCAL_FAILURES)


def _files_except(files: list[Path], rules_dir: Path, skipped: list[str]) -> list[tuple[Path, str]]:
    names = {
        line.split(":", 1)[0] for line in skipped if not line.endswith(": shadowed by bundled")
    }
    good: list[tuple[Path, str]] = []
    for path in files:
        # A skipped file may be unreadable, so check the name before reading.
        if _rule_key(path, rules_dir) in names:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if is_candidate(path, text, rules_dir):
            continue
        good.append((path, text))
    return good


def ruleset_digest(
    rules_dir: Path,
    *,
    overlay: bool | None = None,
    files: list[Path] | None = None,
    shadows: list[str] | None = None,
) -> str:
    """Digest of the rule files in load order. ``files`` and ``shadows`` skip a second directory
    walk for a caller that just listed them."""
    use_overlay = _installed_overlay(rules_dir) if overlay is None else overlay
    if files is None:
        files = rule_files(rules_dir, overlay=use_overlay)
    shadow_lines = tuple(
        shadowed_rule_lines(rules_dir, overlay=use_overlay) if shadows is None else shadows
    )
    keys = [_rule_key(path, rules_dir) for path in files]
    stamp_rows: list[tuple[str, int, int]] = []
    for rule_key, path in zip(keys, files, strict=True):
        try:
            stat = os.stat(path)
        except OSError:
            stamp_rows.append((rule_key, -1, -1))
            continue
        stamp_rows.append((rule_key, stat.st_mtime_ns, stat.st_size))
    # With vendor files loaded the override list is part of the digest, so an edit to it must
    # miss this per-process memo just as an edited rule file does.
    overrides_row: tuple[str, int, int] | None = None
    if any(rule_key.startswith("vendor/") for rule_key in keys):
        overrides_path = vendor_overrides_path()
        try:
            overrides_stat = os.stat(overrides_path)
            overrides_row = (
                str(overrides_path),
                overrides_stat.st_mtime_ns,
                overrides_stat.st_size,
            )
        except OSError:
            overrides_row = (str(overrides_path), -1, -1)
    stamp = (use_overlay, tuple(stamp_rows), shadow_lines, overrides_row)
    # A same-size same-mtime rewrite is caught on the next process. Inside one run the
    # directory is the operator's rules, and hashing every file per scanned input missed the budget.
    key = str(rules_dir)
    cached = _DIGEST.get(key)
    if cached is not None and cached[0] == stamp:
        return cached[1]
    hasher = hashlib.sha256(_CACHE_SALT)
    hasher.update(yara_x_version().encode())
    hasher.update(b"overlay\x00" if use_overlay else b"checkout\x00")
    for rule_key, path in zip(keys, files, strict=True):
        hasher.update(rule_key.encode())
        hasher.update(b"\x00")
        try:
            hasher.update(path.read_bytes())
        except OSError:
            # compile_sources reports an unreadable file; the digest must not abort the scan.
            hasher.update(b"\x01unreadable")
        hasher.update(b"\x00")
    for line in shadow_lines:
        hasher.update(line.encode())
        hasher.update(b"\x00")
    if overrides_row is not None:
        # The override list changes vendor verdicts, so it is part of that ruleset's identity.
        try:
            hasher.update(b"overrides\x00" + vendor_overrides_path().read_bytes())
        except OSError:
            hasher.update(b"overrides\x00\x01missing")
    digest = hasher.hexdigest()
    _DIGEST[key] = (stamp, digest)
    return digest


def _user_cache_dir() -> Path:
    return Path(platformdirs.user_cache_dir("yara-gate"))


def _read_cache(digest: str) -> tuple[object, list[str]] | None:
    path = _user_cache_dir() / f"{digest}.yarc"
    if not path.is_file():
        return None
    import yara_x

    try:
        with path.open("rb") as handle:
            rules = yara_x.Rules.deserialize_from(handle)
    except OSError:
        return None
    skip_path = _user_cache_dir() / f"{digest}.skipped"
    try:
        text = skip_path.read_text(encoding="utf-8")
    except OSError:
        # Without the skip list a vendor skip would vanish from reports. Recompile instead.
        return None
    skipped = [line for line in text.splitlines() if line]
    return rules, skipped


def _write_cache(digest: str, rules: Any, skipped: list[str]) -> None:
    try:
        cache = _user_cache_dir()
        cache.mkdir(parents=True, exist_ok=True)
        # The skip list lands first and each file is renamed into place whole, so a
        # reader never pairs compiled rules with a missing or partial skip list.
        token = secrets.token_hex(4)
        skip_tmp = cache / f".{digest}.{token}.skipped.tmp"
        skip_tmp.write_text("\n".join(skipped) + "\n", encoding="utf-8")
        os.replace(skip_tmp, cache / f"{digest}.skipped")
        rules_tmp = cache / f".{digest}.{token}.yarc.tmp"
        with rules_tmp.open("wb") as handle:
            serialize = rules.serialize_into
            serialize(handle)
        os.replace(rules_tmp, cache / f"{digest}.yarc")
    except OSError:
        return


def _clear_cache(rules_dir: Path) -> None:
    global _MEMO
    _MEMO = None
    _DIGEST.clear()
    _LISTING.clear()
    cache = _user_cache_dir()
    if cache.exists():
        shutil.rmtree(cache, ignore_errors=True)
    legacy = rules_dir / ".cache"
    if legacy.exists():
        shutil.rmtree(legacy, ignore_errors=True)


def _write_skipped(vendor: Path, skipped: list[str]) -> None:
    """Write the skip list. Only rules install and rules update call this."""
    vendor.mkdir(parents=True, exist_ok=True)
    lines = ["# Rules skipped because yara-x could not compile them", ""]
    lines.extend(skipped)
    (vendor / "SKIPPED.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _count_rules(good: list[tuple[Path, str]]) -> int:
    total = 0
    for _path, text in good:
        total += len(_RULE_NAME.findall(text))
    return total


def _find_hunt_rule(rules_dir: Path, rule_id: str) -> Path:
    local = rules_dir / "local"
    token = rule_id.removeprefix("hunt_")
    direct = local / f"hunt_{token}.yar"
    if direct.is_file():
        return direct
    matches = sorted(local.glob(f"*{token}*.yar"))
    if len(matches) == 1:
        return matches[0]
    raise FileNotFoundError(rule_id)
