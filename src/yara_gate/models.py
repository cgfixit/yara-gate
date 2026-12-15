"""Verdicts for one scan. Exit codes are derived from the verdict.

Plain dataclasses, not pydantic models: every ``yara-gate scan`` that a caller starts per file
is a fresh process, and building pydantic's schemas cost more than scanning a small file.
``model_dump`` and ``model_dump_json`` keep the output shape library callers already use.
"""

import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Verdict(StrEnum):
    clean = "clean"
    advisory = "advisory"
    block = "block"
    incomplete = "incomplete"


class Severity(StrEnum):
    # A note is a weak signal: a visible override phrase with nothing else behind it. It is
    # recorded like an advisory and gives the same advisory verdict, and only `agent-document`
    # treats it differently.
    note = "note"
    advisory = "advisory"
    block = "block"


class ScanPolicy(StrEnum):
    default = "default"
    # Holds every non-block finding, notes included, for an input the model would act on.
    agent_ingest = "agent-ingest"
    # Holds advisory findings but records notes, for a document that may quote an attack.
    agent_document = "agent-document"
    # Holds what agent-ingest holds, and a scan in which a reader left a unit unread
    # (``coverage`` other than ``inspected``), for a pipeline that reads only what was read.
    agent_strict = "agent-strict"


# policy_reason values. A policy hold is a block that comes only from promoting advisory or note
# findings; the reviewed-release check (release.py) reads these, so keep the strings in one place.
INGEST_HOLD = "agent-ingest holds advisory and note findings"
DOCUMENT_HOLD = "agent-document holds advisory findings"
DOCUMENT_RELEASE = "agent-document hold released by review"
DOCUMENT_NOTES = "agent-document records note findings"
STRICT_HOLD = "agent-strict holds advisory and note findings"
STRICT_COVERAGE = "agent-strict holds a unit a reader did not finish"
# incomplete_reason of a scan that an error the scanner did not expect ended, such as running out
# of memory. The scan pool replaces a worker that gave one; replay keeps no "scan failed" record.
SCAN_FAILED = "scan failed"
CONTENT_SCAN_FAILED = "content scan failed"
# The sha256 a report carries when its bytes are not known: changed or unreadable during
# intake, too large to hash, or a scan that failed before reading them.
UNKNOWN_SHA256 = "0" * 64


class FindingSource(StrEnum):
    yara = "yara"
    heuristic = "heuristic"
    filetype = "filetype"


class CoverageReader(StrEnum):
    """A reader whose coverage a scan reports. Each records one state per unit it applies to."""

    # A zip, tar, cpio, ar, gzip, bzip2, or xz container whose members were read.
    archive = "archive"
    # A mail message opened as a container of parts.
    mail = "mail"
    # An Office XML part the Office readers took a role for.
    office = "office"
    # An OpenDocument package, by its manifest: a member the manifest marks encrypted is
    # ciphertext that no reader can read without the password.
    opendocument = "opendocument"
    # A PDF stream with a filter, decoded to look for text.
    pdf_stream = "pdf-stream"


class CoverageState(StrEnum):
    """How a reader left a unit, from best to worst: a unit that ends in several is counted
    under the worst."""

    inspected = "inspected"
    # The input uses something the reader does not read (a filter with no decoder, a charset
    # with no codec): those bytes were scanned as written.
    unsupported = "unsupported"
    # A limit stopped the reader before it finished.
    budget = "budget"
    # The input did not parse as the reader expected (a corrupt stream, a part that does not
    # decode, an archive that does not open).
    parse_failed = "parse_failed"


COVERAGE_ORDER = tuple(CoverageState)


class _Dumpable:
    __slots__ = ()

    def model_dump(self, *, exclude: set[str] | None = None) -> dict[str, Any]:
        data: dict[str, Any] = asdict(self)  # type: ignore[call-overload]
        for name in exclude or ():
            data.pop(name, None)
        return data

    def model_dump_json(self) -> str:
        return json.dumps(self.model_dump(), separators=(",", ":"), ensure_ascii=False)


@dataclass(kw_only=True, slots=True)
class Finding(_Dumpable):
    rule_id: str
    offset: int | None = None
    length: int | None = None
    severity: Severity
    source: FindingSource
    member_path: list[str] = field(default_factory=list)
    view: str = "raw"
    namespace: str | None = None

    def __post_init__(self) -> None:
        # A bad value must fail here, as it did when this was validated on construction.
        self.severity = Severity(self.severity)
        self.source = FindingSource(self.source)


@dataclass(kw_only=True, slots=True)
class ScanResult(_Dumpable):
    sha256: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    advisory: bool = False
    note: bool = False
    incomplete_reason: str | None = None
    path: str = ""
    ruleset_sha256: str | None = None
    engine_version: str | None = None
    skipped_rule_files: int = 0
    policy: ScanPolicy = ScanPolicy.default
    policy_reason: str | None = None
    # What ran: how many rules compiled, which yara-gate produced the record, and how long it took.
    compiled_rules: int = 0
    tool_version: str | None = None
    # SHA-256 over the scanner's own sources and parser versions: changes when a reader or
    # heuristic does, even if tool_version and ruleset_sha256 do not.
    detector_sha256: str | None = None
    scan_seconds: float | None = None
    # What was covered, counted up to the point the scan finished or stopped: content units
    # (the file plus archive and mail members), derived views by name, bytes handed to YARA, and
    # YARA time. Counts only; no names, offsets, or content.
    units_scanned: int = 0
    views_scanned: dict[str, int] = field(default_factory=dict)
    web_json_skips: dict[str, int] = field(default_factory=dict)
    bytes_scanned: int = 0
    yara_seconds: float | None = None
    # PDF page-content streams no view could decode, by the filter that kept each unread
    # (``LZWDecode``, ``DCTDecode``, ... or ``other``; never a name taken from the file).
    # Each one is also the note ``heuristic_pdf_content_unread``. Counts only.
    pdf_content_unread: dict[str, int] = field(default_factory=dict)
    # YARA-X keeps the first 1,000,000 matches of each string. A view that filled a list was
    # scanned again with this limit; null when none did. A list full on that rescan, or more
    # lists full than are read again, makes the scan incomplete (``match cap reached``).
    match_rescan_limit: int | None = None
    # Rule files loaded without a match-cap guard (their source did not format or the guard
    # did not compile). A full list in one of their rules is not seen.
    unguarded_rule_files: int = 0
    # For each reader in ``CoverageReader``, how many units it left in each ``CoverageState``.
    # A reader that applied to no unit is absent. Counts only; it never changes the verdict.
    coverage: dict[str, dict[str, int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.verdict = Verdict(self.verdict)
        self.policy = ScanPolicy(self.policy)


def coverage_gap(coverage: dict[str, dict[str, int]]) -> bool:
    """True when a reader left a unit in any state but ``inspected``."""
    return any(
        count > 0
        for states in coverage.values()
        for state, count in states.items()
        if state != CoverageState.inspected.value
    )


def exit_code(result: ScanResult) -> int:
    if result.verdict is Verdict.incomplete:
        return 2
    if result.verdict is Verdict.block:
        return 1
    return 0


def result_from_findings(
    *,
    sha256: str,
    path: str,
    findings: list[Finding],
    incomplete_reason: str | None = None,
) -> ScanResult:
    if incomplete_reason:
        return ScanResult(
            sha256=sha256,
            path=path,
            verdict=Verdict.incomplete,
            findings=findings,
            advisory=False,
            note=False,
            incomplete_reason=incomplete_reason,
        )
    has_block = any(item.severity is Severity.block for item in findings)
    has_advisory = any(item.severity is Severity.advisory for item in findings)
    has_note = any(item.severity is Severity.note for item in findings)
    if has_block:
        verdict = Verdict.block
    elif has_advisory or has_note:
        verdict = Verdict.advisory
    else:
        verdict = Verdict.clean
    return ScanResult(
        sha256=sha256,
        path=path,
        verdict=verdict,
        findings=findings,
        advisory=has_advisory,
        note=has_note,
        incomplete_reason=None,
    )
