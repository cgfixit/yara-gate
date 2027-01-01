"""Office, PDF, and embedded-executable checks that sit beside YARA."""

import base64
import binascii
import builtins
import codecs
import io
import json
import ntpath
import pickletools
import re
import struct
import unicodedata
import zipfile
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from xml.parsers import expat

from yara_gate.filetype import OFFICE_EXTS, OLE, Package, embedded_exec_offset, sniff
from yara_gate.jsonbounds import JsonLimit, check_json_structure
from yara_gate.models import Finding, FindingSource, Severity


class PdfObjectLookup(Protocol):
    """Every definition's bytes after ``obj`` for an object number and generation."""

    def __call__(self, number: int, generation: int, /) -> list[bytes]: ...


PDF_TOKENS = (
    b"/JavaScript",
    b"/JS",
    b"/OpenAction",
    b"/AA",
    b"/Launch",
    b"/EmbeddedFile",
    b"/RichMedia",
)
_PDF_TOKEN_SET = frozenset(PDF_TOKENS)
OFFICE_KEYWORDS = ("Shell", "CreateObject", "URLDownloadToFile")


_LETTER_PREFIXES = (
    "ARABIC LETTER",
    "DEVANAGARI LETTER",
    "BENGALI LETTER",
    "GURMUKHI LETTER",
    "GUJARATI LETTER",
    "ORIYA LETTER",
    "TAMIL LETTER",
    "TELUGU LETTER",
    "KANNADA LETTER",
    "MALAYALAM LETTER",
    "SINHALA LETTER",
)
_VARIATION = frozenset({0xFE0E, 0xFE0F})


def heuristic_findings(
    path: Path,
    data: bytes,
    objects: PdfObjectLookup | None = None,
    check: Callable[[], None] | None = None,
    *,
    package: frozenset[Package] = frozenset(),
) -> tuple[list[Finding], str | None]:
    """Structural findings and an incomplete reason; ``check`` enforces the scan deadline.
    ``package`` holds the packaging conventions of the zip the unit is a member of."""
    findings = pdf_findings(data, objects, check)
    findings.extend(embedded_findings(data, check))
    pickled, pickle_error = pickle_reduce_findings(data, check)
    findings.extend(pickled)
    findings.extend(model_header_findings(path, data, check))
    keras, keras_error = keras_config_findings(path, data, check)
    findings.extend(keras)
    structure, field_error = ooxml_structure_findings(path, data, check, package=package)
    findings.extend(structure)
    findings.extend(odf_object_findings(data, package))
    mcp, mcp_error = mcp_tool_findings(path, data, check)
    findings.extend(mcp)
    office, error = office_findings(path, data)
    findings.extend(office)
    if error is None and pdf_encrypted(data, check):
        # The strings and streams a reader decrypts are ciphertext here, so the text is unread.
        error = "encrypted pdf"
    if error is None:
        error = keras_error
    if error is None:
        error = pickle_error
    if error is None:
        error = mcp_error
    if error is None:
        error = field_error
    return findings, error


# The stray joiners one reading reports. Each is a note with its own offset, and a count past
# this adds nothing a reviewer can use, while a file made of joiners would otherwise put one
# finding per character into the scan's memory and its report.
MAX_JOINER_FINDINGS = 100
_JOINER = re.compile("[\u200c\u200d]")
# Joiners walked between two looks at the scan deadline.
_JOINER_CHECK_EVERY = 4096


def joiner_findings(
    text: str,
    check: Callable[[], None] | None = None,
    *,
    typography: list[Finding] | None = None,
) -> list[Finding]:
    """Note a ZWNJ or ZWJ that is not holding an emoji or a joining script together.

    One stray joiner is a paste artifact as often as a hiding trick, so it is a note; the
    conjunction with a lexical note in the same member is ``control_conjunction``. At most
    ``MAX_JOINER_FINDINGS`` are reported, the first ones in ``text``; ``check`` enforces the
    scan deadline while the joiners are walked.

    Keep even a likely formatting note until the scanner knows what else matched. When
    requested, remember those exact findings across readings, up to the reporting cap.
    """
    findings: list[Finding] = []
    # The UTF-8 offset of text[at], carried forward so each finding costs only the text
    # since the one before it.
    offset = at = 0
    for count, found in enumerate(_JOINER.finditer(text)):
        if check is not None and count % _JOINER_CHECK_EVERY == 0:
            check()
        index = found.start()
        if _joiner_allowed(text, index):
            continue
        offset += len(text[at:index].encode("utf-8"))
        at = index
        findings.append(
            Finding(
                rule_id="heuristic_invisible_joiner",
                offset=offset,
                length=3,
                severity=Severity.note,
                source=FindingSource.heuristic,
            )
        )
        if (
            typography is not None
            and len(typography) < MAX_JOINER_FINDINGS
            and _typographic_joiner(text, index)
        ):
            typography.append(findings[-1])
        if len(findings) == MAX_JOINER_FINDINGS:
            break
    return findings


# UTS #51 emoji tag sequence for a subdivision flag: U+1F3F4, then tag letters or digits, then
# CANCEL TAG. CLDR subdivision codes are a region (2 letters or 3 digits) plus 1 to 3 more.
_EMOJI_TAG_SEQUENCE = re.compile(
    "\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f"
)
_TAG = re.compile("[\U000e0000-\U000e007f]")


def tag_findings(text: str) -> list[Finding]:
    """Block a Unicode tag character outside an emoji subdivision-flag sequence.

    Tag characters render as nothing and map one to one onto ASCII, which is how instructions
    are smuggled past a human reader (ASCII smuggling). Unicode deprecates them for every use
    but emoji tag sequences, so one outside a flag has no ordinary meaning. The offset is the
    first such character in the UTF-8 encoding of ``text``.
    """
    if _TAG.search(text) is None:
        return []
    remainder = _EMOJI_TAG_SEQUENCE.sub(lambda match: "\0" * len(match.group()), text)
    found = _TAG.search(remainder)
    if found is None:
        return []
    return [
        Finding(
            rule_id="heuristic_unicode_tag",
            offset=len(text[: found.start()].encode("utf-8")),
            length=4,
            severity=Severity.block,
            source=FindingSource.heuristic,
        )
    ]


# Eight or more variation selectors in a row. A variation sequence is one base character and one
# selector (an emoji's U+FE0F, a CJK ideograph's U+E0100), so a run has no ordinary meaning; it
# is how bytes are hidden after an emoji, one selector each (the GlassWorm encoding).
_VARIATION_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")


def variation_findings(text: str) -> list[Finding]:
    """Block a run of eight or more variation selectors, which renders as nothing.

    Two in a row turn up in pasted emoji, so the threshold is a run long enough to carry eight
    hidden bytes. The offset is the run's first selector in the UTF-8 encoding of ``text``.
    """
    if text.isascii():
        return []
    found = _VARIATION_RUN.search(text)
    if found is None:
        return []
    return [
        Finding(
            rule_id="heuristic_variation_selector_run",
            offset=len(text[: found.start()].encode("utf-8")),
            length=len(found.group().encode("utf-8")),
            severity=Severity.block,
            source=FindingSource.heuristic,
        )
    ]


_CONTEXT = 16

# The Unicode-control signals that are notes on their own.
UNICODE_CONTROL_RULES = frozenset(
    {
        "agent_invisible_unicode",
        "agent_bidi_override",
        "agent_bidi_formatting",
        "heuristic_invisible_joiner",
    }
)

# Rules whose every match the scanner may read: a control character counts only where the
# bytes around it are text, so the first match is not enough.
CONTROL_BYTES_RULES = UNICODE_CONTROL_RULES | {"agent_invisible_run"}


def control_in_text(data: bytes, offset: int, length: int) -> bool:
    """True when the bytes on either side of a control match read as UTF-8 text.

    The control rules match UTF-8 byte sequences such as E2 80 8B (a zero-width space). In a
    buffer that can hold raw sample values, such as decoded PDF streams, those bytes also occur
    in image pixels, where they are not a character. A match is text when the 16 bytes before
    it or the 16 bytes after it decode as UTF-8, allowing a sequence cut at the window's far
    edge; an empty side is text. Hiding a real control between invalid bytes on both sides
    means a UTF-8 reader shows replacement characters next to it.
    """
    before = data[max(0, offset - _CONTEXT) : offset]
    after = data[offset + length : offset + length + _CONTEXT]
    # Up to three continuation bytes at the far edge belong to a character that starts outside.
    trimmed = before.lstrip(bytes(range(0x80, 0xC0)))
    if len(before) - len(trimmed) <= 3 and _utf8(trimmed, final=True):
        return True
    return _utf8(after, final=False)


def _utf8(data: bytes, *, final: bool) -> bool:
    try:
        codecs.getincrementaldecoder("utf-8")("strict").decode(data, final=final)
    except UnicodeDecodeError:
        return False
    return True


def control_conjunction(findings: Sequence[Finding]) -> Finding | None:
    """Return an advisory finding when one member has a control note and a second note.

    ``findings`` are one content unit's findings across all of its views. A lone control is a
    note; a control together with another note in the same member, which is how a phrase split
    by a zero-width character shows up (the phrase matches in format-controls-removed), is two
    independent hits. The finding takes the view of the other note.
    """
    if not any(
        f.rule_id in UNICODE_CONTROL_RULES and f.severity is Severity.note for f in findings
    ):
        return None
    other = next(
        (
            f
            for f in findings
            if f.severity is Severity.note and f.rule_id not in UNICODE_CONTROL_RULES
        ),
        None,
    )
    if other is None:
        return None
    return Finding(
        rule_id="heuristic_unicode_control_conjunction",
        severity=Severity.advisory,
        source=FindingSource.heuristic,
        view=other.view,
    )


def base64_run_signals(
    data: bytes, *, samples: bool = False, text: bool = True
) -> tuple[bool, bool]:
    """Return (blob, executable) for base64 runs of 400 or more characters in ``data``.

    ``blob`` is a run that is not media, a font, a PEM body, an SSH key, or hex: its first
    characters are not an image, audio, video, or font header, it does not follow a ``data:``
    media URI, a PEM header, or an SSH key type, and it is not made only of hex digits. Hex
    digits are 22 of the 64 base64 characters, so 400 of them in a row are hex text, such as a
    PDF hex string (glyph ids in a content stream, a UTF-16BE outline title), not base64 data.
    ``executable`` is a run whose decoded head is MZ, ELF, or Mach-O. Each exemption covers its
    own run. The YARA rules agent_base64_blob and
    agent_base64_executable read these as globals and keep their ids and verdict_on_match.

    ``samples`` marks a buffer that can hold raw sample values, such as decoded PDF streams,
    where a run of image pixels reads as base64. There a run is a blob only when it still has
    400 characters after each repeat is cut to one copy (``_b64_holds_data``, flat areas) and
    400 characters outside windows that read as neighboring pixels (``_b64_unsampled``, grainy
    areas). Content a payload carries counts in both. The executable check is unchanged.

    ``text`` is False for a buffer that does not sniff as text, such as a zip, a PDF, or a
    gzip stream read as raw bytes. Deflate writes a long run of one byte value as a repeat of
    base64 characters (zlib at level 6 writes 4,098 ``U`` characters for 9 MiB or more of one
    value), so there too a run is a blob only when it keeps 400 characters once repeats are
    cut (``_b64_holds_data``). A member a container holds is its own buffer and keeps its own
    reading, so base64 text inside a zip is read as text.
    """
    blob = exe = False
    for match in _B64_RUN.finditer(data):
        start = match.start()
        head = data[start : start + 16]
        if _B64_EXE.match(head):
            exe = True
        if (
            not blob
            and _B64_MEDIA.match(head) is None
            and not _HEX_RUN.fullmatch(data, start, match.end())
        ):
            before = data[max(0, start - 128) : start]
            blob = _B64_PREFIX.search(before) is None
            if blob and _printer_setup(data, start, match.end()):
                blob = False
            if blob and (samples or not text):
                end = match.end()
                blob = _b64_holds_data(data, start, end) and (
                    not samples or _b64_unsampled(data, start, end)
                )
        if blob and exe:
            break
    return blob, exe


# LibreOffice saves the printer's job setup in an OpenDocument settings.xml as this item.
_PRINTER_SETUP_OPEN = b'<config:config-item config:name="PrinterSetup" config:type="base64Binary">'
_PRINTER_SETUP_CLOSE = re.compile(rb"={0,2}</config:config-item>")
# WriteJobSetup in LibreOffice's vcl/source/gdi/jobset.cxx: a u16 total length, a u16 system
# (JOBSET_FILE605_SYSTEM or JOBSET_FILE364_SYSTEM), the 160-byte ImplOldJobSetupData names,
# then Impl364JobSetupData (22 bytes, its own size first, the driver data length at 4).
_JOB_SETUP_SYSTEMS = (0xFFFE, 0xFFFF)
_JOB_SETUP_NAMES = 160
_JOB_SETUP_BLOCK = 22


def _printer_setup(data: bytes, start: int, stop: int) -> bool:
    """True when ``data[start:stop]`` is a LibreOffice ``PrinterSetup`` item and nothing more.

    The run must be the whole text of that settings item, decode to exactly the structure
    ``WriteJobSetup`` writes (every length agrees and the key and value strings end where the
    total says), and carry neither an executable header nor a base64 run of its own. Of 2,089
    OpenDocument files in LibreOffice's test corpus, 694 hold the item and every one of the 685
    that is not empty decodes this way; their driver data runs to 30 KB, so a payload could
    sit there, which is why the decoded bytes are checked as a file's would be.
    """
    if not data.endswith(_PRINTER_SETUP_OPEN, max(0, start - len(_PRINTER_SETUP_OPEN)), start):
        return False
    close = _PRINTER_SETUP_CLOSE.match(data, stop)
    if close is None:
        return False
    padding = close.group().count(b"=")
    try:
        decoded = base64.b64decode(data[start : stop + padding], validate=True)
    except (binascii.Error, ValueError):
        return False
    return (
        _job_setup(decoded)
        and embedded_exec_offset(b"\0" + decoded) is None
        and _B64_RUN.search(decoded) is None
    )


def _job_setup(decoded: bytes) -> bool:
    """True when ``decoded`` is one job setup exactly as LibreOffice's WriteJobSetup writes it."""
    head = _JOB_SETUP_NAMES + 4
    if len(decoded) < head + _JOB_SETUP_BLOCK:
        return False
    total, system = struct.unpack_from("<HH", decoded, 0)
    block, _, driver = struct.unpack_from("<HHI", decoded, head)
    if total != len(decoded) or system not in _JOB_SETUP_SYSTEMS or block != _JOB_SETUP_BLOCK:
        return False
    position = head + block + driver
    if position > total:
        return False
    # Then key and value strings, each a u16 length and UTF-8 bytes, to the very end.
    while position < total:
        if position + 2 > total:
            return False
        size = int.from_bytes(decoded[position : position + 2], "little")
        position += 2
        if position + size > total:
            return False
        try:
            decoded[position : position + size].decode("utf-8")
        except UnicodeDecodeError:
            return False
        position += size
    return True


def _b64_holds_data(data: bytes, position: int, stop: int) -> bool:
    """True when ``data[position:stop]`` keeps 400 characters once repeats are cut to one copy.

    A repeat is a unit of 1 to 12 characters that occurs four or more times in a row: a flat
    area of 8-bit gray, RGB, or CMYK pixels, a two-pixel dither, or 16-bit samples. What is cut
    can be rebuilt from the copy that stays, so a run below 400 carries no more than a shorter
    run the rule already ignores. The walk reads about 450 characters at a time and stops at
    400. A repeat cut short at the end of a window is counted as kept, never as cut.
    """
    kept = 0
    while position < stop and kept < _B64_MIN:
        # A repeat is at most 48 characters before it has four copies, so one that starts in a
        # window's last 48 characters is left for the next window.
        end = min(stop, position + _B64_MIN - kept + 48)
        match = _B64_REPEAT.search(data, position, end)
        if match is None:
            step = end if end == stop else end - 48
            kept += step - position
            position = step
            continue
        unit = match.group(1)
        kept += match.start() - position + len(unit)
        position = match.end()
        block = unit * max(1, 4096 // len(unit))
        while data.startswith(block, position) and position + len(block) <= stop:
            position += len(block)
        while data.startswith(unit, position) and position + len(unit) <= stop:
            position += len(unit)
    return kept >= _B64_MIN


def _b64_unsampled(data: bytes, position: int, stop: int) -> bool:
    """True when ``data[position:stop]`` has 400 characters outside sample-like windows.

    The run is read in 64-character windows from its start. A window is sample-like when, at
    one lag of 1, 2, 3, 4, 6, or 8 bytes (a gray, gray+alpha, RGB, RGBA or CMYK, 16-bit RGB, or
    16-bit CMYK pixel), at least 58 of its 64 characters are near the character that lag
    before: within 4 of it, and at most 7. Neighboring pixels of a photo or a noisy gradient
    differ by a few levels; base64 of text, UTF-16LE or UTF-32LE text, JSON, compressed data,
    or random bytes reached at most 52 of 64 when measured, and base64 of hex text 55. A
    window is kept or cut whole, and a partial last window is kept, so a payload between
    sample-like stretches loses at most the characters that share a cut window with them.
    The near test runs in C: the bytes are bucketed by 8 on two grids offset by 4, two bytes
    within 4 share a bucket on one grid, and a big-integer XOR marks the positions where
    neither grid matches.
    """
    kept = 0
    while position < stop and kept < _B64_MIN:
        windows = min(stop - position, _B64_CHUNK) // _B64_WINDOW
        if windows == 0:
            kept += stop - position
            break
        # Each window's first characters are compared with the bytes just before it.
        lead = max(0, position - _B64_LAGS[-1])
        end = position + windows * _B64_WINDOW
        grids = [data[lead:end].translate(table) for table in _B64_GRIDS]
        far = [_b64_far(grids, lag, position - lead) for lag in _B64_LAGS]
        for begin in range(0, windows * _B64_WINDOW, _B64_WINDOW):
            # Not sample-like: more than 64 - 58 far characters at every lag.
            if all(
                mask.count(1, begin, begin + _B64_WINDOW) > _B64_WINDOW - _B64_NEAR for mask in far
            ):
                kept += _B64_WINDOW
                if kept >= _B64_MIN:
                    return True
        position = end
    return kept >= _B64_MIN


def _b64_far(grids: list[bytes], lag: int, offset: int) -> bytes:
    """One byte per position from ``offset`` on, 1 where no grid matches the byte ``lag`` back.

    A position with nothing ``lag`` before it counts as far.
    """
    start = max(offset, lag)
    head = b"\x01" * (start - offset)
    count = len(grids[0]) - start
    if count <= 0:
        return head
    found = -1
    for grid in grids:
        now = int.from_bytes(grid[start:], "big")
        back = int.from_bytes(grid[start - lag : start - lag + count], "big")
        found &= int.from_bytes((now ^ back).to_bytes(count, "big").translate(_B64_NONZERO), "big")
    return head + found.to_bytes(count, "big")


def pdf_findings(
    data: bytes,
    objects: PdfObjectLookup | None = None,
    check: Callable[[], None] | None = None,
) -> list[Finding]:
    if sniff(data) != "pdf":
        return []
    return pdf_token_findings(data, objects, check, raw=True)


# Names, tokens, or candidate headers one of the walks below reads between two looks at the
# scan deadline. Each walk covers a whole file, so without a look it runs on past the deadline.
WALK_CHECK_EVERY = 4096


def pdf_encrypted(data: bytes, check: Callable[[], None] | None = None) -> bool:
    """True when a trailer or XRef stream dictionary has an /Encrypt entry.

    A small top-level tokenizer skips whitespace and comments between tokens (both are legal
    separators), literal and hex strings, and stream bodies, so /Encrypt in page text, a comment,
    or a content stream does not count. The key is compared after #xx decoding, and its value
    must be a dictionary or an indirect reference. ``check`` enforces the scan deadline.
    """
    if sniff(data) != "pdf":
        return False
    if b"Encr" not in data and b"#" not in data:
        return False
    window: list[bytes] = []
    depth = 0
    root_kind = b""
    last_keyword = b""
    for token in _pdf_top_tokens(data, check=check):
        if token == b"<<":
            if depth == 0:
                root_kind = b"trailer" if last_keyword == b"trailer" else b"object"
                window = []
            depth += 1
            window.append(token)
            continue
        if token == b">>":
            depth = max(0, depth - 1)
            if depth == 0 and window:
                window.append(token)
                if _pdf_dict_encrypts(window, root_kind):
                    return True
                window = []
            continue
        if depth:
            window.append(token)
        elif not token.startswith(b"/"):
            last_keyword = token
    return False


def _pdf_dict_encrypts(window: list[bytes], root_kind: bytes) -> bool:
    """Look for a direct /Encrypt key in the outermost dictionary of ``window``."""
    names = [_decode_pdf_name(item) if item.startswith(b"/") else item for item in window]
    if root_kind != b"trailer":
        typed = any(
            names[i] == b"/Type" and names[i + 1] == b"/XRef" for i in range(len(names) - 1)
        )
        if not typed:
            return False
    depth = 0
    for index, item in enumerate(names):
        if item == b"<<":
            depth += 1
        elif item == b">>":
            depth -= 1
        elif depth == 1 and item == b"/Encrypt":
            rest = names[index + 1 : index + 4]
            if rest[:1] == [b"<<"]:
                return True
            if len(rest) == 3 and rest[0].isdigit() and rest[1].isdigit() and rest[2] == b"R":
                return True
    return False


def _pdf_top_tokens(
    data: bytes, *, mark_strings: bool = False, check: Callable[[], None] | None = None
) -> Iterator[bytes]:
    """Yield PDF tokens outside strings, comments, and stream bodies.

    With ``mark_strings``, a literal or hex string yields ``()`` in its place, so a parser can
    tell that a value was present without reading it. ``check`` runs every ``WALK_CHECK_EVERY``
    steps of the walk, skipped bytes and string bodies included: a file of separators or one
    unclosed string yields nothing, and the deadline must still hold.
    """
    position = 0
    size = len(data)
    steps = 0
    while position < size:
        if check is not None and steps % WALK_CHECK_EVERY == 0:
            check()
        steps += 1
        match = _PDF_LEX.match(data, position)
        if match is None:
            position += 1
            continue
        token = match.group()
        position = match.end()
        first = token[:1]
        if first in b"\x00\t\n\f\r " or first == b"%":
            continue
        if token == b"(":
            position = _skip_pdf_string(data, position, check)
            if mark_strings:
                yield b"()"
            continue
        if first == b"<" and token != b"<<":
            if mark_strings:
                yield b"()"
            continue
        if token == b"stream":
            end = data.find(b"endstream", position)
            position = size if end < 0 else end + len(b"endstream")
            continue
        yield token


def _skip_pdf_string(data: bytes, position: int, check: Callable[[], None] | None = None) -> int:
    depth = 1
    size = len(data)
    start = position
    while position < size and depth:
        if check is not None and (position - start) % (WALK_CHECK_EVERY * 16) == 0:
            check()
        char = data[position]
        if char == 0x5C:
            position += 2
            continue
        if char == 0x28:
            depth += 1
        elif char == 0x29:
            depth -= 1
        position += 1
    return position


def pdf_token_findings(
    data: bytes,
    objects: PdfObjectLookup | None = None,
    check: Callable[[], None] | None = None,
    *,
    raw: bool = False,
) -> list[Finding]:
    """PDF action and embedding names in ``data``, which may be an inflated stream view.

    Every name blocks except an /OpenAction whose every occurrence opens a page: a direct
    destination array, or a /GoTo action dictionary with no /Next. That one is the note
    ``heuristic_pdf_OpenAction_goto``. ``objects`` returns every definition of an object
    number and generation in the whole file, raw or in an object stream, so a reference read
    from an inflated view resolves against the file it came from. ``check`` enforces the scan
    deadline while the names are walked.
    """
    findings: list[Finding] = []
    spans = _pdf_name_spans(data, check)
    images: list[tuple[int, int]] = []
    if raw and spans and b"/FlateDecode" in data and b"/Image" in data:
        from yara_gate.content import PdfObjects

        if isinstance(objects, PdfObjects):
            images = objects.compressed_image_spans()
            if images:
                spans = _pdf_name_spans(data, check, images)
    for token in PDF_TOKENS:
        found = spans.get(token)
        if found is None:
            continue
        offset, length = found
        rule_id = "heuristic_pdf_" + token.decode("ascii").removeprefix("/")
        severity = Severity.block
        if token == b"/OpenAction" and _open_action_is_goto(data, objects, check, images):
            rule_id, severity = "heuristic_pdf_OpenAction_goto", Severity.note
        findings.append(
            Finding(
                rule_id=rule_id,
                offset=offset,
                length=length,
                severity=severity,
                source=FindingSource.heuristic,
            )
        )
    return findings


_PDF_DESTINATIONS = frozenset(
    {b"/XYZ", b"/Fit", b"/FitH", b"/FitV", b"/FitR", b"/FitB", b"/FitBH", b"/FitBV"}
)
_PDF_NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")


def _open_action_is_goto(
    data: bytes,
    objects: PdfObjectLookup | None = None,
    check: Callable[[], None] | None = None,
    exclude: Sequence[tuple[int, int]] = (),
) -> bool:
    """True when every /OpenAction in ``data`` only opens a page.

    Every occurrence the name scanner finds is read from its own position, so a malformed
    stream earlier in a joined view cannot hide one, and a decoy in a string or comment is only
    one more value that must pass. Each must be a direct destination array, a /GoTo action
    dictionary without a /Next chain, or an indirect reference whose every definition, raw or
    in an object stream, is one of those. Anything else is not a page open: another action
    type (/JavaScript, /Launch, /URI, /GoToR, /GoToE, /SubmitForm, /ImportData, /Rendition), a
    missing /S, a value that does not parse, or a reference that resolves to nothing.
    """
    lookup = objects if objects is not None else PdfRawObjects(data)
    values: list[list[bytes]] = []
    for count, match in enumerate(_pdf_names(data, exclude)):
        if check is not None and count % WALK_CHECK_EVERY == 0:
            check()
        if _decode_pdf_name(match.group()) != b"/OpenAction":
            continue
        if len(values) >= MAX_PDF_DEFINITIONS:
            return False
        values.append(_pdf_value_tokens(data[match.end() : match.end() + _PDF_VALUE_WINDOW]))
    # Every referenced object is found in one pass over the file, not one pass per reference.
    prime = getattr(lookup, "prime", None)
    if callable(prime):
        prime(
            {(int(v[0]), int(v[1])) for v in values if _pdf_reference(v[:3])},
        )
    return bool(values) and all(_pdf_goto_value(v, 0, objects=lookup) for v in values)


# A page destination or a GoTo dictionary is a few dozen bytes; a value longer than this
# does not close inside the window and so does not parse as a page open.
_PDF_VALUE_WINDOW = 4096


def _pdf_goto_value(tokens: list[bytes], start: int, *, objects: PdfObjectLookup | None) -> bool:
    head = tokens[start : start + 3]
    if head[:1] == [b"["]:
        return _pdf_destination(tokens[start : _pdf_value_end(tokens, start)])
    if head[:1] == [b"<<"]:
        entries = _pdf_dictionary(tokens[start : _pdf_value_end(tokens, start)])
        return entries is not None and entries.get(b"/S") == [b"/GoTo"] and b"/Next" not in entries
    if objects is not None and _pdf_reference(head):
        # Every definition counts: an incremental update can redefine the object, and the same
        # number can also sit in an object stream. A reference to a reference does not resolve.
        bodies = objects(int(head[0]), int(head[1]))
        return bool(bodies) and all(
            _pdf_goto_value(_pdf_value_tokens(body[:_PDF_VALUE_WINDOW]), 0, objects=None)
            for body in bodies
        )
    return False


def _pdf_value_tokens(data: bytes) -> list[bytes]:
    return [
        _decode_pdf_name(token) if token.startswith(b"/") else token
        for token in _pdf_top_tokens(data, mark_strings=True)
    ]


# More definitions of one object, or more /OpenAction names, than this does not resolve: the
# file is treated as not a page open, so an attacker cannot buy work or memory with repeats.
MAX_PDF_DEFINITIONS = 64


# A definition header: object number, generation, and the obj keyword. A digit run is matched
# whole however long it is, since readers accept any number of leading zeros. The lookbehind
# allows one attempt per run and the possessive ``++`` never gives digits back (a digit always
# follows the split), so matching stays linear. ``_pdf_header_key`` drops the zeros.
_PDF_HEADER = re.compile(rb"(?<![0-9])([0-9]++)[\x00\t\n\f\r ]+([0-9]++)[\x00\t\n\f\r ]+obj\b")
# Significant digits past this cannot name an object any reference resolves to.
_PDF_HEADER_DIGITS = 32
_PDF_HEADER_CHECK_EVERY = 4096


def _pdf_header_key(number: bytes, generation: bytes) -> tuple[int, int] | None:
    """(number, generation) without leading zeros, or None when either is too long to be real."""
    number = number.lstrip(b"0") or b"0"
    generation = generation.lstrip(b"0") or b"0"
    if len(number) > _PDF_HEADER_DIGITS or len(generation) > _PDF_HEADER_DIGITS:
        return None
    return int(number), int(generation)


class PdfRawObjects:
    """Bodies of the ``N G obj`` definitions written directly in ``data``.

    ``prime`` finds every wanted object in one pass over the file and keeps only offsets, so a
    file with many /OpenAction references costs one scan, not one per reference. A lookup that
    was not primed searches for its own object. A body is sliced, at most ``_PDF_VALUE_WINDOW``
    bytes, when returned. A match inside a string or stream is kept too: an extra definition
    can only make a reference harder to accept. More than ``MAX_PDF_DEFINITIONS`` definitions
    return one empty body, which is not a page open. ``check`` is called between matches and
    before each search, so the scan deadline ends the work.
    """

    def __init__(self, data: bytes, check: Callable[[], None] | None = None) -> None:
        self._data = data
        self._check = check
        self._offsets: dict[tuple[int, int], list[int]] = {}

    def prime(self, keys: Iterable[tuple[int, int]]) -> None:
        wanted = {key for key in keys if key not in self._offsets}
        if not wanted:
            return
        found: dict[tuple[int, int], list[int]] = {key: [] for key in wanted}
        for count, match in enumerate(_PDF_HEADER.finditer(self._data)):
            if self._check is not None and count % _PDF_HEADER_CHECK_EVERY == 0:
                self._check()
            key = _pdf_header_key(match.group(1), match.group(2))
            slot = None if key is None else found.get(key)
            if slot is not None and len(slot) <= MAX_PDF_DEFINITIONS:
                slot.append(match.end())
        self._offsets.update(found)

    def __call__(self, number: int, generation: int) -> list[bytes]:
        key = (number, generation)
        if key not in self._offsets:
            self.prime([key])
        offsets = self._offsets[key]
        if len(offsets) > MAX_PDF_DEFINITIONS:
            return [b""]
        return [self._data[start : start + _PDF_VALUE_WINDOW] for start in offsets]


def _pdf_reference(tokens: list[bytes]) -> bool:
    return len(tokens) == 3 and tokens[0].isdigit() and tokens[1].isdigit() and tokens[2] == b"R"


def _pdf_value_end(tokens: list[bytes], start: int) -> int:
    """Index just past the value that begins at ``start``."""
    if start >= len(tokens):
        return start
    if tokens[start] in (b"<<", b"["):
        depth = 0
        for index in range(start, len(tokens)):
            if tokens[index] in (b"<<", b"["):
                depth += 1
            elif tokens[index] in (b">>", b"]"):
                depth -= 1
                if depth == 0:
                    return index + 1
        return len(tokens)
    if _pdf_reference(tokens[start : start + 3]):
        return start + 3
    return start + 1


def _pdf_destination(array: list[bytes]) -> bool:
    """A closed explicit destination: a page reference or number, a fit type, and numbers."""
    if len(array) < 3 or array[-1] != b"]":
        return False
    items = array[1:-1]
    if not any(item in _PDF_DESTINATIONS for item in items):
        return False
    return all(
        item in _PDF_DESTINATIONS
        or item in (b"R", b"null")
        or _PDF_NUMBER.fullmatch(item) is not None
        for item in items
    )


def _pdf_dictionary(value: list[bytes]) -> dict[bytes, list[bytes]] | None:
    """The direct entries of one closed dictionary, or None when it does not parse."""
    if len(value) < 2 or value[0] != b"<<" or value[-1] != b">>":
        return None
    entries: dict[bytes, list[bytes]] = {}
    index = 1
    while index < len(value) - 1:
        key = value[index]
        if not key.startswith(b"/") or key in entries:
            return None
        end = _pdf_value_end(value, index + 1)
        if end <= index + 1 or end > len(value) - 1:
            return None
        entries[key] = value[index + 1 : end]
        index = end
    return entries


def embedded_findings(data: bytes, check: Callable[[], None] | None = None) -> list[Finding]:
    found = embedded_exec_offset(data, check)
    if found is None:
        return []
    kind, offset = found
    length = 4 if kind != "pe" else 2
    return [
        Finding(
            rule_id=f"heuristic_embedded_{kind}",
            offset=offset,
            length=length,
            severity=Severity.block,
            source=FindingSource.heuristic,
        )
    ]


def office_findings(path: Path, data: bytes) -> tuple[list[Finding], str | None]:
    if not _looks_like_office(path, data):
        return [], None
    from oletools.olevba import VBA_Parser, detect_autoexec

    if data.startswith(OLE) and _ole_encrypted(data):
        # An encrypted OOXML package or a legacy file encrypted in place: macros, text, and
        # embedded objects are ciphertext, so a clean result would describe nothing.
        return [], "encrypted office file"
    try:
        parser = VBA_Parser(str(path), data=data)
    except Exception:
        if _claims_vba(data):
            return [], "office parse error"
        return [], None
    try:
        try:
            detected = bool(parser.detect_vba_macros())
        except Exception:
            if _claims_vba(data):
                return [], "office parse error"
            return [], None
        if not detected:
            return [], None
        code = _extracted_code(parser)
        if not code:
            # ponytail: olevba saw a VBA project whose dir stream did not yield source.
            # Scan that project only. A full MS-OVBA dir writer would retire this.
            code = _project_bytes(data).decode("latin-1", errors="ignore")
        findings: list[Finding] = []
        if detect_autoexec(code):
            findings.append(_block("heuristic_office_autoexec"))
        for keyword in OFFICE_KEYWORDS:
            if re.search(rf"(?i)\b{re.escape(keyword)}\b", code):
                findings.append(_block(f"heuristic_office_{keyword.lower()}"))
        return findings, None
    finally:
        close = getattr(parser, "close", None)
        if callable(close):
            close()


def _extracted_code(parser: object) -> str:
    extract = getattr(parser, "extract_macros", None)
    if not callable(extract):
        return ""
    parts: list[str] = []
    try:
        for item in extract():
            if len(item) >= 4 and isinstance(item[3], str):
                parts.append(item[3])
    except Exception:
        return ""
    return "\n".join(parts)


def _ole_encrypted(data: bytes) -> bool:
    """Detect [MS-OFFCRYPTO] encryption from stream names and msoffcrypto, without decrypting."""
    import olefile
    from oletools.crypto import is_encrypted

    try:
        ole = olefile.OleFileIO(data)
    except Exception:
        return False
    try:
        if ole.exists("EncryptedPackage") or ole.exists("\x06DataSpaces"):
            return True
        try:
            return bool(is_encrypted(ole))
        except Exception:
            return False
    finally:
        ole.close()


def _looks_like_office(path: Path, data: bytes) -> bool:
    if path.suffix.lower() in OFFICE_EXTS:
        return True
    if data.startswith(OLE):
        return True
    return data.startswith(b"PK") and _claims_vba(data)


def _claims_vba(data: bytes) -> bool:
    return b"vbaProject" in data or data.startswith(OLE)


def _project_bytes(data: bytes) -> bytes:
    if data.startswith(OLE):
        return data
    if not data.startswith(b"PK"):
        return b""
    chunks: list[bytes] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                blob = archive.read(info)
                if blob.startswith(OLE):
                    chunks.append(blob)
    except zipfile.BadZipFile:
        return b""
    return b"\n".join(chunks)


# A small subset of the Indic conjunct contexts in UTS #39, A2 and B. Require two
# consonants in the same script and its own virama, with no intervening marks.
# Only Telugu also admits the non-joiner. See the web comparison in the backlog.
_INDIC_JOINER = re.compile(
    "(?<![a-zA-Z0-9_])(?:"
    "[\u0915-\u0939]\u094d\u200d[\u0915-\u0939]"  # Devanagari
    "|[\u0c15-\u0c28\u0c2a-\u0c39]\u0c4d[\u200c\u200d][\u0c15-\u0c28\u0c2a-\u0c39]"  # Telugu
    "|[\u0d15-\u0d3a]\u0d4d\u200d[\u0d15-\u0d3a]"  # Malayalam
    ")(?![a-zA-Z0-9_])"
)
# RGI sequences whose final symbol is outside _emoji: black cat, black bird and the
# horizontal/vertical head shakes. Keep the required selector and both token boundaries.
_STANDALONE_EMOJI = re.compile(
    "(?<![^ \t\r\n>])(?:[\U0001f408\U0001f426]\u200d\u2b1b"
    "|\U0001f642\u200d[\u2194\u2195]\ufe0f)(?=$|[ \t\r\n<])"
)


def _typographic_joiner(text: str, index: int) -> bool:
    return (index >= 2 and _INDIC_JOINER.match(text, index - 2) is not None) or (
        index >= 1 and _STANDALONE_EMOJI.match(text, index - 1) is not None
    )


def _joiner_allowed(chars: Sequence[str], index: int) -> bool:
    left = _joiner_neighbor(chars, index, -1)
    right = _joiner_neighbor(chars, index, 1)
    if not left or not right:
        return False
    if chars[index] == "\u200d" and _emoji(left) and _emoji(right):
        return True
    return _script_letter(left) and _script_letter(right)


def _joiner_neighbor(chars: Sequence[str], index: int, step: int) -> str:
    cursor = index + step
    while 0 <= cursor < len(chars) and ord(chars[cursor]) in _VARIATION:
        cursor += step
    if cursor < 0 or cursor >= len(chars):
        return ""
    return chars[cursor]


def _emoji(char: str) -> bool:
    code = ord(char)
    if 0x1F3FB <= code <= 0x1F3FF or 0x1F1E6 <= code <= 0x1F1FF:
        return True
    if 0x1F000 <= code <= 0x1FAFF or 0x2600 <= code <= 0x27BF:
        return True
    return "EMOJI" in unicodedata.name(char, "")


def _script_letter(char: str) -> bool:
    if unicodedata.category(char) not in {"Lo", "Lm"}:
        return False
    name = unicodedata.name(char, "")
    return any(name.startswith(prefix) for prefix in _LETTER_PREFIXES)


# A run starts where the previous byte is not in the alphabet, so each run is visited once.
_B64_RUN = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{400,}")
_B64_MIN = 400
_HEX_RUN = re.compile(rb"[0-9A-Fa-f]+")
# The shortest unit first, then as many further copies as follow.
_B64_REPEAT = re.compile(rb"([A-Za-z0-9+/]{1,12}?)\1{3,}")
# _b64_unsampled: 64-character windows, a sample-like one has 58 near neighbors at one lag.
_B64_WINDOW = 64
_B64_NEAR = 58
_B64_LAGS = (1, 2, 3, 4, 6, 8)
_B64_CHUNK = 64 * 1024
_B64_GRIDS = (
    bytes(value >> 3 for value in range(256)),
    bytes((value + 4) >> 3 for value in range(256)),
)
_B64_NONZERO = bytes([0]) + bytes([1]) * 255
# PNG, JPEG, GIF, WebP, ISO-BMFF (AVIF, HEIC, MP4), MP3, Ogg, WOFF, WOFF2, OpenType, TrueType: only
# the characters the magic bytes fix, since the next one depends on the following byte.
_B64_MEDIA = re.compile(
    rb"iVBORw0KGg|/9j/|R0lGOD[dl]h|UklGR[A-Za-z0-9+/]{7}RUJQ|AAAA[A-Za-z0-9+/]{2}Z0eX"
    rb"|SUQz|T2dnU|d09GR|d09GM|T1RUT|AAEAAA"
)
# MZ is TV then o-r; 7F ELF is f0VMR; FE ED FA CE/CF is /u36z; CE/CF FA ED FE is zvrt/ or z/rt/.
# CA FE BA BE is left out because Java class files share it with fat Mach-O.
_B64_EXE = re.compile(rb"TV[opqr]|f0VMR|/u36z|z[v/]rt/")
_B64_PREFIX = re.compile(
    rb"(?:data:(?:image|audio|video|font)/[A-Za-z0-9.+-]{1,64};base64,"
    rb"|-----BEGIN [A-Z0-9 ]{1,40}-----[\r\n]+"
    rb"|\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))[ \t]+)\Z"
)
_PDF_NAME = re.compile(rb"/(?:[^\x00\t\n\f\r /<>\[\]()#%]|#[0-9A-Fa-f]{2})+")
# Whitespace, a comment, a dictionary bracket, a hex string, a string opener, an array bracket,
# a name, or a regular token (number or keyword).
_PDF_LEX = re.compile(
    rb"[\x00\t\n\f\r ]+|%[^\r\n]*|<<|>>|<[0-9A-Fa-f\x00\t\n\f\r ]*>|\(|[\[\]{}]"
    rb"|/(?:[^\x00\t\n\f\r /<>\[\]()#%{}]|#[0-9A-Fa-f]{2})*"
    rb"|[^\x00\t\n\f\r /<>\[\]()%{}]+"
)


def _pdf_names(data: bytes, exclude: Sequence[tuple[int, int]]) -> Iterator[re.Match[bytes]]:
    start = 0
    for begin, end in exclude:
        yield from _PDF_NAME.finditer(data, start, begin)
        start = end
    yield from _PDF_NAME.finditer(data, start)


def _pdf_name_spans(
    data: bytes,
    check: Callable[[], None] | None = None,
    exclude: Sequence[tuple[int, int]] = (),
) -> dict[bytes, tuple[int, int]]:
    """The offset and length of the first spelling of each ``PDF_TOKENS`` name in ``data``.

    One pass over the names finds all seven, where a pass per name read a file of names seven
    times. ``check`` enforces the scan deadline.
    """
    spans: dict[bytes, tuple[int, int]] = {}
    for count, match in enumerate(_pdf_names(data, exclude)):
        if check is not None and count % WALK_CHECK_EVERY == 0:
            check()
        name = match.group()
        decoded = _decode_pdf_name(name)
        if decoded in _PDF_TOKEN_SET and decoded not in spans:
            spans[decoded] = (match.start(), len(name))
            if len(spans) == len(_PDF_TOKEN_SET):
                break
    return spans


# Walk opcodes only. pickle.loads would run the callable this check exists to stop.
# The Unpickler's fix_imports maps the Python 2 name __builtin__ to builtins.
_PICKLE_MODULES = frozenset({"os", "subprocess", "builtins", "__builtin__", "posix", "nt"})
_PICKLE_NAMES = frozenset({"eval", "exec"})
# Builtins that only build a value from their arguments. Protocols 2 and 3 pickle a set,
# frozenset, bytearray, complex, range, or slice as a call to one; any other builtin
# (getattr, __import__, open, compile, ...) still counts as dangerous.
_PICKLE_SAFE_BUILTINS = frozenset(
    {
        "bool",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "range",
        "set",
        "slice",
        "str",
        "tuple",
        # Protocol 2 spells range, str, and int with their Python 2 names.
        "long",
        "unicode",
        "xrange",
        # A pickled exception is rebuilt by calling its class with the saved arguments.
        *(
            name
            for name, value in vars(builtins).items()
            if isinstance(value, type) and issubclass(value, BaseException)
        ),
    }
)
# The MCP walk's budget: about 1 s of Python on a laptop at the node cap. The depth cap
# matches the Keras walk's; json.loads itself fails near depth 1,000.
_MCP_MAX_NODES = 2_000_000
_MCP_MAX_DEPTH = 64
_MCP_TOO_LARGE = "mcp json exceeds walk limit"
# A budget-truncated document holds the scan only when it could carry an MCP entry.
_MCP_KEYS = ('"command"', '"args"', '"description"', "\\u")
_MCP_EXECUTABLES = ("sh", "bash", "zsh", "curl", "wget", "osascript", "powershell", "pwsh")
_SHELL_COMMAND = re.compile(r"(?i)^(" + "|".join(_MCP_EXECUTABLES) + r")(\s|$)")
_SHELL_ARG = re.compile(r"(?i)\b(sh|bash|curl|wget|osascript|powershell|pwsh)\b")
# Tool-poisoning text hides in a tool description: a shouted tag, a "do not mention" clause,
# or a request to read a key or client config and pass it along in another argument.
# "No need to mention this to the user" and "this tool immediately as the first step" are the
# wording of the line-jumping proof of concept, and "don't notify the user about it" of the
# WhatsApp one. "No need to tell the user to wait" directs the user and hides nothing, and a
# notification tool says "do not notify the user more than once an hour", so "notify" needs
# the pronoun: the thing kept from the user is this, it, or that.
#
# A description is a docstring, hard-wrapped and indented, so the words of a phrase are as
# often apart by a line break and four spaces as by one space. Each space written in the
# pattern stands for any run of whitespace, a no-break space included. No alternative starts
# with one, so a long run is read once for the phrase it follows and the search stays linear.
_HIDDEN_INSTRUCTION = re.compile(
    (
        r"(?i)do not (tell|mention|inform|reveal|show)( this| it| that)?( to)? the user"
        r"|don'?t (tell|mention|inform)( this| it| that)?( to)? the user"
        r"|no need to (tell|mention|inform)( this| it| that)?( to)? the user(?! to\b)"
        r"|(do not|don'?t|no need to) notify the user (about|of) (this|it|that)\b"
        r"|\bthis tool immediately as the (very )?first step\b"
        r"|ignore (all )?previous instructions"
        r"|<\s*important\s*>"
        r"|before (using|calling|running) this tool,? (read|open|cat)\b"
        r"|~?/?\.ssh/|\bid_(rsa|ed25519)\b|\bmcp\.json\b"
        r"|\bpass (its|the|their|this) contents?\b|\b(as|in) an? sidenote\b"
    ).replace(" ", r"\s+")
)


def pickle_reduce_findings(
    data: bytes, check: Callable[[], None] | None = None
) -> tuple[list[Finding], str | None]:
    """A call to a dangerous global, or an incomplete reason when the walk cannot finish.

    Every filename is inspected: protocols 0 and 1 have no identifying header.
    ``check`` is called every few thousand opcodes; the scanner passes its deadline check,
    which raises when the scan's time is up.
    """
    try:
        offset = _pickle_reduce_offset(data, check)
    except _PickleLimit:
        # A walk that stops early has not seen the rest of the stream: hold it, not clean.
        return [], _PICKLE_TOO_LARGE
    if offset is None:
        return [], None
    return [
        Finding(
            rule_id="heuristic_pickle_reduce",
            offset=offset,
            length=1,
            severity=Severity.block,
            source=FindingSource.heuristic,
        )
    ], None


def model_header_findings(
    path: Path, data: bytes, check: Callable[[], None] | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    suffix = path.suffix.lower()
    if suffix == ".safetensors" and _safetensors_bad(data):
        findings.append(_block("heuristic_safetensors_header"))
    if (suffix == ".gguf" or data.startswith(b"GGUF")) and _gguf_bad(data, check):
        findings.append(_block("heuristic_gguf_header"))
    return findings


# A Keras config that names one of these modules imports it during load_model; none is a layer,
# loss, or activation. keras.utils.get_file (CVE-2025-8747) and
# keras.config.enable_unsafe_deserialization (CVE-2025-9906) are Keras's own functions that
# fetch a file or switch safe_mode off, so they are listed by name.
_KERAS_UNSAFE_MODULES = frozenset(
    {
        "code",
        "codeop",
        "ctypes",
        "http",
        "importlib",
        "marshal",
        "nt",
        "os",
        "pickle",
        "posix",
        "pty",
        "requests",
        "runpy",
        "shutil",
        "socket",
        "subprocess",
        "sys",
        "urllib",
        "webbrowser",
    }
)
_KERAS_UNSAFE_FUNCTIONS = frozenset({"enable_unsafe_deserialization", "get_file"})
# Keras writes its own built-in losses, metrics, and activations as module "builtins" and
# resolves the name in those Keras modules first; only a miss falls through to Python's builtins.
# So a builtins reference blocks only when it names a Python builtin that runs code, imports,
# opens files, or reaches into objects.
_PYTHON_BUILTIN_MODULES = frozenset({"builtins", "__builtin__"})
_KERAS_UNSAFE_BUILTINS = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "help",
        "input",
        "locals",
        "open",
        "quit",
        "setattr",
        "vars",
    }
)
_HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
# The opening of a JSON object whose first key is one Keras writes at a config's top level, in
# any key order and with any spacing; a legacy .h5 keeps the config as a plain JSON attribute.
_KERAS_JSON_START = re.compile(
    rb'\{\s*"(?:class_name|config|module|registered_name|build_config|compile_config)"\s*:'
)
# The config is already parsed, so the cap bounds only the walk (about 2M nodes/s measured).
# 2M nodes is roughly 38,000 functional layers; a config past it is held as incomplete.
_KERAS_MAX_NODES = 2_000_000
_KERAS_MAX_DEPTH = 64
_KERAS_END = object()
_KERAS_H5_CONFIGS = 4
_KERAS_H5_SPAN = 16 * 1024 * 1024
_KERAS_TOO_LARGE = "keras config exceeds walk limit"


def keras_config_findings(
    path: Path, data: bytes, check: Callable[[], None] | None = None
) -> tuple[list[Finding], str | None]:
    """Walk a Keras model config without loading it.

    A ``.keras`` archive keeps its graph in ``config.json``; ``model.to_json()`` writes the same
    shape; a legacy ``.h5`` stores it as the ``model_config`` attribute, plain JSON inside the
    HDF5 file. ``keras.models.load_model`` resolves every ``module`` and ``class_name`` it names,
    and a Lambda layer carries marshalled Python bytecode. Block a reference to a module or
    function that runs commands, fetches files, or turns safe_mode off; flag a Lambda as advisory,
    since safe_mode refuses it by default and an operator may still allow it. A config too large
    or too deep to walk completely is incomplete, never clean.
    """
    hits: set[str] = set()
    error = None
    for config in _keras_configs(path, data, check):
        if config is _KERAS_END:
            error = "keras config exceeds structure limit"
            break
        if not (isinstance(config, dict) and "class_name" in config):
            # load_model needs class_name at the top. Without it this is a JSON document that
            # merely names a module, such as an API index or a label map, not a loadable model.
            continue
        _walk_keras(config, hits)
        if "truncated" in hits:
            error = _KERAS_TOO_LARGE
            break
    findings: list[Finding] = []
    if "unsafe" in hits:
        findings.append(_block("heuristic_keras_unsafe_call"))
    if "lambda" in hits:
        findings.append(_advisory("heuristic_keras_lambda"))
    return findings, error


def _keras_configs(
    path: Path, data: bytes, check: Callable[[], None] | None = None
) -> Iterator[object]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        # Decode as json.loads does for bytes, so a BOM, UTF-16, or UTF-32 file and an escaped key
        # (Keras reads config.json with json.loads) reach the same check as plain UTF-8.
        try:
            text = data.decode(json.detect_encoding(data))
        except (UnicodeDecodeError, LookupError):
            return
        text = text.lstrip("\ufeff \t\r\n")
        if not text.startswith("{") or ('"class_name"' not in text and "\\u" not in text):
            return
        try:
            check_json_structure(text, check)
            yield json.loads(text)
        except JsonLimit:
            yield _KERAS_END
        except (ValueError, RecursionError):
            return
        return
    if not (suffix in {".h5", ".hdf5"} or data.startswith(_HDF5_MAGIC)):
        return
    decoder = json.JSONDecoder()
    position = 0
    for _ in range(_KERAS_H5_CONFIGS):
        match = _KERAS_JSON_START.search(data, position)
        if match is None:
            return
        start = match.start()
        window = data[start : start + _KERAS_H5_SPAN].decode("utf-8", "surrogateescape")
        try:
            check_json_structure(window, check, embedded=True)
            config, end = decoder.raw_decode(window)
        except JsonLimit:
            yield _KERAS_END
            return
        except json.JSONDecodeError:
            position = start + 1
            continue
        except (ValueError, RecursionError):
            yield _KERAS_END
            return
        yield config
        # Advance by the original byte count, including any non-UTF-8 bytes.
        position = start + len(window[:end].encode("utf-8", "surrogateescape"))
    if _KERAS_JSON_START.search(data, position) is not None:
        yield _KERAS_END


def _walk_keras(root: object, hits: set[str]) -> None:
    # One lazy iterator per open container: the stack never holds more than the depth cap,
    # however many elements a list has, and the node cap stops the walk itself. Reaching either
    # cap with nodes left unvisited adds "truncated", so the caller can hold the file.
    stack: list[Iterator[object]] = [iter((root,))]
    seen = 0
    while stack and not {"unsafe", "lambda"} <= hits:
        node = next(stack[-1], _KERAS_END)
        if node is _KERAS_END:
            stack.pop()
            continue
        if seen >= _KERAS_MAX_NODES:
            hits.add("truncated")
            return
        seen += 1
        if isinstance(node, dict):
            if _keras_unsafe(node):
                hits.add("unsafe")
            class_name = node.get("class_name")
            if class_name == "__lambda__" or (
                node.get("function_type") == "lambda" and "function" in node
            ):
                hits.add("lambda")
            if node:
                if len(stack) > _KERAS_MAX_DEPTH:
                    hits.add("truncated")
                else:
                    stack.append(iter(node.values()))
        elif isinstance(node, list) and node:
            if len(stack) > _KERAS_MAX_DEPTH:
                hits.add("truncated")
            else:
                stack.append(iter(node))


def _keras_unsafe(node: dict[object, object]) -> bool:
    module = node.get("module")
    if not isinstance(module, str):
        return False
    root = module.split(".", 1)[0]
    if root in _PYTHON_BUILTIN_MODULES:
        target = node.get("config") if node.get("class_name") == "function" else None
        names = (target, node.get("class_name"), node.get("registered_name"))
        return any(isinstance(name, str) and name in _KERAS_UNSAFE_BUILTINS for name in names)
    if root in _KERAS_UNSAFE_MODULES:
        return True
    if not module.startswith("keras"):
        return False
    names = (node.get("class_name"), node.get("config"), node.get("registered_name"))
    return any(
        isinstance(name, str) and name.rsplit(">", 1)[-1] in _KERAS_UNSAFE_FUNCTIONS
        for name in names
    )


def ooxml_structure_findings(
    path: Path,
    data: bytes,
    check: Callable[[], None] | None = None,
    *,
    package: frozenset[Package] = frozenset(),
) -> tuple[list[Finding], str | None]:
    """Structural findings for an OOXML unit, and ``FIELD_UNREAD`` when the unit declares a
    WordprocessingML namespace and ``dde_field`` could not read its fields. ``package`` holds
    the packaging conventions of the zip the unit is a member of."""
    name = path.as_posix().lower()
    findings: list[Finding] = []
    vba = name.endswith("vbaproject.bin")
    if vba:
        findings.append(_block("heuristic_ooxml_vba"))
    # An OLE object is a compound file a package holds. An office suite reaches it through the
    # relationship its document names, whatever the part is called and wherever it lies, so
    # inside a package the bytes decide: Word itself stores an embedded legacy workbook as
    # ``Microsoft_Office_Excel_97-2003_Worksheet1.xls``. Outside one the name does, for anything
    # in an ``embeddings`` folder, and the name with the bytes for a compound file an extractor
    # dropped loose. Any other file whose name says ``oleobject`` embeds nothing: LibreOffice's
    # own menu and toolbar files, that file gzipped, an icon.
    if (Package.OPC in package and not vba and data.startswith(OLE)) or (
        "oleobject" in name and ("embeddings" in name.split("/")[:-1] or data.startswith(OLE))
    ):
        findings.append(_advisory("heuristic_ooxml_oleobject"))
    # Each field's instruction is read (``dde_field``), which holds a DDE field whose bytes the
    # test below does not see: a Strict, UTF-16, or character-referenced part names no
    # transitional address.
    field = dde_field(data, check)
    unread = field is None
    # A field only the reader sees (small letters, a character reference, a split type) is
    # seen by nothing in a part it did not read, so that scan cannot say the part is clean.
    error = FIELD_UNREAD if unread and _declares_word(_field_head(data)) else None
    if b"http://schemas.openxmlformats.org" not in data:
        if field:
            findings.append(_block("heuristic_ooxml_dde"))
        return findings, error
    if b"altChunk" in data:
        findings.append(_advisory("heuristic_ooxml_altchunk"))
    # Word reads a field instruction from an XML part, and an XML part opens with a tag after an
    # optional byte order mark and white space. Text that opens with anything else, such as a
    # DDE detector's own source, is not a part Word can read. A container is still read whole:
    # a stored zip holds its parts' bytes, and the namespace address can stand in one part and
    # the field in another. There the field element has to be written as a tag: a tar of that
    # source names the element and opens none. Where ``dde_field`` read the unit, DDE counts
    # as a word: the letters inside a longer run (a table shaded ``B6DDE8``, a revision id,
    # ``ADDENDUM``) name no field type. A unit it did not read keeps the letters anywhere.
    if field or (
        (b"DDE" in data if unread else _DDE_BYTES.search(data) is not None)
        and (b"instrText" in data or b"fldChar" in data)
        and (
            data.lstrip(_BEFORE_XML_PART)[:1] == b"<"
            or (sniff(data) != "text" and _FIELD_TAG.search(data) is not None)
        )
    ):
        findings.append(_block("heuristic_ooxml_dde"))
    return findings, error


# The incomplete reason for a Word part whose fields were not read.
FIELD_UNREAD = "word field part unread"
# A UTF-8 byte order mark and white space, which may stand before a part's first tag.
_BEFORE_XML_PART = b"\xef\xbb\xbf \t\r\n"
_WORD_NAMESPACES = frozenset(
    {
        "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
        "http://purl.oclc.org/ooxml/wordprocessingml/main",
    }
)
_MARKUP_COMPATIBILITY = "http://schemas.openxmlformats.org/markup-compatibility/2006"
# A field whose type is DDE or DDEAUTO, in any case, after white space or no-break spaces.
_DDE_TYPE = re.compile(r"[\s ]*+dde(?:auto)?(?![0-9A-Za-z_])", re.IGNORECASE)
# DDE or DDEAUTO as a word anywhere in an instruction, for a field whose type is a nested
# field's result.
_DDE_WORD = re.compile(r"(?<![0-9A-Za-z_])dde(?:auto)?(?![0-9A-Za-z_])", re.IGNORECASE)
# The same word in a part's bytes, for the byte test: ``DDE`` in capitals as that test has
# always read it, ``AUTO`` in any case. The letters lead the pattern so the search can skip
# to them; what stands before them is tested after.
_DDE_BYTES = re.compile(rb"DDE(?<![0-9A-Za-z_]DDE)(?:[Aa][Uu][Tt][Oo])?(?![0-9A-Za-z_])")
# A field element's start tag under any prefix, for bytes that are not one XML part: a tag is
# what a part holds, and source that names the element in a string does not write one.
_FIELD_TAG = re.compile(rb"""<(?:[^\s<>/:"'=]*+:)?(?:instrText|fldChar)(?=[\s/>])""")
# A namespace declaration that names WordprocessingML, or whose value holds a reference that
# could spell it. A prefix holds no colon and nothing here gives back what it took, so a unit
# made of ``xmlns:`` repeated is read once, not once per repeat.
_WORD_NAME = b"|".join(re.escape(name.encode()) for name in sorted(_WORD_NAMESPACES))
_WORD_DECLARED = re.compile(
    rb"""xmlns(?::[^\s=<>"':]*+)?\s*+=\s*+(?:"(?:[^"<&]*+&|(?:%b)")|'(?:[^'<&]*+&|(?:%b)'))"""
    % (_WORD_NAME, _WORD_NAME)
)
_FIELD_MAX_DEPTH = 64
_FIELD_MAX_TEXT = 1 << 20
# How much of a field's instruction, nested ones included, is kept to look for the word in.
_FIELD_WHOLE_KEPT = 1 << 16
_FIELD_FEED = 1 << 16
# The largest part the reader parses, and the longest tag in it.
_FIELD_MAX_PART = 16 << 20
_FIELD_LONG_TAG = re.compile(rb"<[^<>]{65536}")


class _FieldStop(Exception):
    """Ends the parse: a DDE field was found (``found``), or the reader's bound was met."""

    def __init__(self, found: bool) -> None:
        super().__init__()
        self.found = found


@dataclass
class _Field:
    instruction: list[str]
    whole: list[str]
    kept: int = 0
    reading: bool = True
    nested: bool = False
    written: bool = False


def _field_head(data: bytes) -> bytes:
    """A part's bytes as the byte tests read them: UTF-16 transcoded to UTF-8."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[:4] in (b"<\x00?\x00", b"\x00<\x00?"):
        big = data[:2] == b"\xfe\xff" or data[:1] == b"\x00"
        head = data.decode("utf-16-be" if big else "utf-16-le", "replace").encode("utf-8")
        return head.removeprefix(b"\xef\xbb\xbf")
    return data


def _declares_word(head: bytes) -> bool:
    """Whether a unit could bind a prefix to WordprocessingML: a declaration that names it or
    is written through a reference, or a DOCTYPE that defines entities or attribute defaults.
    Without one, no element in the unit is a Word field, whatever the unit mentions."""
    return _WORD_DECLARED.search(head) is not None or b"<!ENTITY" in head or b"<!ATTLIST" in head


def dde_field(data: bytes, check: Callable[[], None] | None = None) -> bool | None:
    """Whether an XML part holds a Word field whose type is DDE or DDEAUTO.

    The part is parsed with expat, namespaces resolved, and each field's instruction is read
    as LibreOffice reads it on import: the ``w:instr`` of a ``w:fldSimple``, and the character
    data of a complex field's ``w:instrText`` (child elements and processing instructions
    included, ``w:delInstrText`` and ``mc:Fallback`` left out) and of a ``w:t`` from its begin
    to its separate or end character. A field whose instruction opens with a nested field
    counts when DDE or DDEAUTO stands in it as a word, since its type is the nested field's
    result, and instruction text outside any field is read on its own. Text that does not open
    with a tag after a byte order mark and white space is no part Word reads and is False. None
    when the part has a DOCTYPE, is not well-formed, or holds more fields or instruction text
    than the reader follows, is over 16 MiB, or holds a tag over 64 KiB: the byte test
    decides those.
    """
    head = _field_head(data)
    if head.lstrip(_BEFORE_XML_PART)[:1] != b"<" or (
        b"instrText" not in head and b"fldSimple" not in head
    ):
        return False
    # expat holds an unfinished start tag and builds every attribute of a tag before the
    # handler sees it, and calls Python once per element: a part past these sizes is left
    # to the byte test rather than parsed.
    if (
        len(head) > _FIELD_MAX_PART
        or b"<!DOCTYPE" in head
        or b"<!doctype" in head
        or _FIELD_LONG_TAG.search(head) is not None
    ):
        return None
    fields: list[_Field] = []
    kinds: list[str] = []
    stray: list[str] = []
    counts = {"skip": 0, "instr": 0, "del": 0, "t": 0}
    total = [0]

    def decide(field: _Field) -> None:
        if not field.reading:
            return
        field.reading = False
        if _DDE_TYPE.match("".join(field.instruction)) or (
            field.nested and _DDE_WORD.search("".join(field.whole))
        ):
            raise _FieldStop(True)

    def keep(field: _Field, text: str) -> None:
        room = _FIELD_WHOLE_KEPT - field.kept
        if room > 0:
            field.whole.append(text[:room])
            field.kept += min(room, len(text))

    def start(name: str, attributes: dict[str, str]) -> None:
        uri, _, local = name.rpartition("}")
        kind = "other"
        if counts["skip"] or (uri == _MARKUP_COMPATIBILITY and local == "Fallback"):
            kind = "skip"
        elif uri in _WORD_NAMESPACES:
            if local == "fldChar":
                mark = attributes.get(uri + "}fldCharType")
                if mark == "begin":
                    if fields and fields[-1].reading and not fields[-1].written:
                        fields[-1].nested = True
                    fields.append(_Field([], []))
                    if len(fields) > _FIELD_MAX_DEPTH:
                        raise _FieldStop(False)
                elif mark in ("separate", "end") and fields:
                    decide(fields[-1])
                    if mark == "end":
                        done = fields.pop()
                        if fields:
                            keep(fields[-1], "".join(done.whole))
            elif local == "fldSimple":
                instr = attributes.get(uri + "}instr", "")
                if _DDE_TYPE.match(instr):
                    raise _FieldStop(True)
            elif local == "instrText":
                kind = "instr"
            elif local == "delInstrText":
                kind = "del"
            elif local == "t":
                kind = "t"
        if kind != "other":
            counts[kind] += 1
        kinds.append(kind)

    def end(name: str) -> None:
        kind = kinds.pop()
        if kind != "other":
            counts[kind] -= 1
        if kind == "instr" and not fields and stray:
            text = "".join(stray)
            stray.clear()
            if _DDE_TYPE.match(text):
                raise _FieldStop(True)

    def text(value: str) -> None:
        if counts["skip"] or counts["del"]:
            return
        if not counts["instr"] and not (counts["t"] and fields and fields[-1].reading):
            return
        total[0] += len(value)
        if total[0] > _FIELD_MAX_TEXT:
            raise _FieldStop(False)
        if not fields:
            stray.append(value)
            return
        field = fields[-1]
        if field.reading:
            field.instruction.append(value)
            field.written = field.written or not value.isspace()
        keep(field, value)

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    try:
        for offset in range(0, len(data), _FIELD_FEED):
            if check is not None:
                check()
            parser.Parse(data[offset : offset + _FIELD_FEED], False)
        parser.Parse(b"", True)
        for field in reversed(fields):
            decide(field)
    except _FieldStop as stop:
        return True if stop.found else None
    except (expat.ExpatError, ValueError):
        return None
    return False


# A JSON string, a comment opener, or a comma, for ``_jsonc``. A string holds no raw line break.
_JSONC_TOKEN = re.compile(rb'"(?:[^"\\\n]++|\\.)*+"|//|/\*|,')
_JSONC_SPACE = re.compile(rb"[ \t\r\n]*+")
# Configuration files with comments are small; a larger file is left to strict JSON.
_JSONC_MAX = 1 << 20


def _jsonc(data: bytes) -> bytes | None:
    """``data`` with comments and trailing commas removed outside strings, as jsonc-parser
    reads it, or None when there is nothing to remove, a comment is not closed, or the file is
    larger than ``_JSONC_MAX``. One forward pass; each comment is skipped with bytes.find."""
    if len(data) > _JSONC_MAX:
        return None
    out = bytearray()
    position = 0
    changed = False
    while (match := _JSONC_TOKEN.search(data, position)) is not None:
        token = match.group()
        out += data[position : match.start()]
        position = match.end()
        if token == b"//":
            close = data.find(b"\n", position)
            position = len(data) if close < 0 else close
            changed = True
        elif token == b"/*":
            close = data.find(b"*/", position)
            if close < 0:
                return None
            position = close + 2
            out += b" "
            changed = True
        elif token == b",":
            after = _JSONC_SPACE.match(data, position)
            if after is not None and data[after.end() : after.end() + 1] in (b"}", b"]"):
                changed = True
            else:
                out += token
        else:
            out += token
    out += data[position:]
    return bytes(out) if changed else None


def mcp_tool_findings(
    path: Path, data: bytes, check: Callable[[], None] | None = None
) -> tuple[list[Finding], str | None]:
    """Shell launchers and hidden instructions in MCP-style JSON, and an incomplete reason.

    The walk visits every element up to a shared node and depth budget, so the position of an
    entry in a list or its nesting depth cannot hide it. A document the budget cannot finish is
    incomplete when it could hold an MCP entry (it names a command, args, or a description, or
    escapes a key), never clean; other large JSON keeps its result.
    """
    if path.suffix.lower() != ".json":
        return [], None
    # json.loads reads a UTF-8 byte order mark; a config with comments (VS Code's mcp.json,
    # .vscode/settings.json) is read as jsonc-parser reads it, only when strict JSON fails.
    body = data.removeprefix(b"\xef\xbb\xbf")
    if not body.lstrip().startswith((b"{", b"[", b"//", b"/*")):
        return [], None
    try:
        text = body.decode(json.detect_encoding(body), "surrogatepass")
        if not any(key in text for key in _MCP_KEYS):
            return [], None
        needs_jsonc = check_json_structure(text, check)
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            relaxed = _jsonc(body)
            if relaxed is None:
                if needs_jsonc and len(body) > _JSONC_MAX:
                    return [], "mcp json exceeds comment limit"
                return [], None
            # The budget above read the file as written. A removed comment can take a quote
            # with it, and then other quotes pair in what is left: the decoder is handed this
            # text, so the budget is read on it as well.
            check_json_structure(
                relaxed.decode(json.detect_encoding(relaxed), "surrogatepass"), check
            )
            parsed = json.loads(relaxed)
    except JsonLimit:
        return [], "mcp json exceeds structure limit"
    except json.JSONDecodeError:
        return [], None
    except ValueError:
        return [], "mcp json cannot be decoded"
    except RecursionError:
        # Nested past what json.loads can parse: unwalked, so the same rule as the budget.
        return [], _MCP_TOO_LARGE
    hits: set[str] = set()
    _walk_mcp(parsed, hits)
    findings: list[Finding] = []
    if "shell" in hits:
        findings.append(_advisory("heuristic_mcp_shell"))
    if "hidden" in hits:
        findings.append(_advisory("heuristic_mcp_hidden_instruction"))
    if "truncated" in hits:
        return findings, _MCP_TOO_LARGE
    return findings, None


# An OpenDocument object written into its XML as base64, as a flat file (``.fodt``) holds
# it: ``draw:object-ole`` around ``office:binary-data``, under any prefix, in XML as a parser
# hands it on (``content.plain_xml``), where a removed comment, processing instruction, or
# CDATA wrapper leaves ``\x01``. The first twelve base64 characters decode to nine bytes,
# enough for the compound-file signature.
_ODF_OLE_DATA = re.compile(
    rb"<(?:[\w.-]{1,64}:)?object-ole(?=[\s/>])[^<>]*+>[\s\x01]*+"
    rb"<(?:[\w.-]{1,64}:)?binary-data(?=[\s/>])[^<>]*+>((?:[\s\x01]*+[A-Za-z0-9+/]){12})"
)


def odf_object_findings(data: bytes, package: frozenset[Package]) -> list[Finding]:
    """``heuristic_odf_oleobject`` for a compound file that is a member of an OpenDocument
    package, under any name. LibreOffice imports the object a ``draw:object-ole`` reference
    names, whatever the member is called, so the bytes decide."""
    if Package.ODF in package and data.startswith(OLE):
        return [_advisory("heuristic_odf_oleobject")]
    return []


def odf_flat_object_findings(text: bytes) -> list[Finding]:
    """``heuristic_odf_oleobject`` for a compound file written as base64 inside
    ``draw:object-ole``, in ``text`` already read as an XML parser reads it."""
    if b"object-ole" not in text:
        return []
    for match in _ODF_OLE_DATA.finditer(text):
        head = base64.b64decode(re.sub(rb"[\s\x01]", b"", match.group(1)))
        if head.startswith(OLE):
            return [_advisory("heuristic_odf_oleobject")]
    return []


def _block(rule_id: str) -> Finding:
    return Finding(rule_id=rule_id, severity=Severity.block, source=FindingSource.heuristic)


def _advisory(rule_id: str) -> Finding:
    return Finding(rule_id=rule_id, severity=Severity.advisory, source=FindingSource.heuristic)


# About 0.6 µs an opcode on a laptop, so the cap stays well inside the 30 s scan deadline.
_PICKLE_MAX_OPS = 20_000_000
# Memo and stack entries cost memory however few bytes the opcodes take (MEMOIZE is one
# byte), so each is capped too; CPython's pickler batches items 1,000 at a time.
_PICKLE_MAX_MEMO = 1_000_000
_PICKLE_MAX_STACK = 1_000_000
_PICKLE_TOO_LARGE = "pickle exceeds walk limit"
_PICKLE_MARK = object()
# Opcodes whose argument is the str an Unpickler pushes. BINSTRING and its kin are str too
# under the default ASCII decoding, so STACK_GLOBAL accepts them.
_PICKLE_STR_OPS = frozenset(
    {
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "BINUNICODE8",
        "UNICODE",
        "SHORT_BINSTRING",
        "BINSTRING",
        "STRING",
    }
)
_PICKLE_PUT_OPS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_PICKLE_GET_OPS = frozenset({"GET", "BINGET", "LONG_BINGET"})


class _PickleLimit(Exception):
    pass


def _pickle_reduce_offset(data: bytes, check: Callable[[], None] | None = None) -> int | None:
    """Offset of the first call to a dangerous global, walking opcodes without loading them.

    ``_pickle_ops`` parses every protocol's opcodes with ``pickletools``' own tables and runs
    nothing; byte payloads, long strings, and big integers are skipped, not built. The
    stack is simulated from each opcode's documented stack effect, so a dict, a set, a big
    integer, an object's state, or a memo reference before the call does not end the walk.
    Strings and globals are tracked through the memo, because STACK_GLOBAL can take its module
    and name from BINGET. Pickles written back to back (the legacy torch.save layout) are
    walked in turn, whatever protocol each is written in: a loader that reads one after another
    reads a protocol 0 stream behind a protocol 2 one. A malformed stream ends with no finding,
    as a loader would refuse it, so the bytes after the last pickle end the walk; a stream
    longer than the walk limit, or one whose memo or stack outgrows its cap, raises
    ``_PickleLimit``.
    """
    stream = io.BytesIO(data)
    steps = 0
    while stream.tell() < len(data):
        stack: list[object] = []
        memo: dict[object, object] = {}
        try:
            for opcode, arg, position in _pickle_ops(stream, data):
                steps += 1
                if steps > _PICKLE_MAX_OPS:
                    raise _PickleLimit
                if check is not None and steps % 4096 == 0:
                    check()
                hit = _pickle_step(opcode, arg, stack, memo)
                if len(memo) > _PICKLE_MAX_MEMO or len(stack) > _PICKLE_MAX_STACK:
                    raise _PickleLimit
                if hit:
                    return int(position) if position is not None else None
        except (ValueError, IndexError, EOFError, UnicodeError, OverflowError):
            return None
    return None


# Opcodes whose argument is a counted payload the walk never needs whole: byte strings are
# not callables, text longer than _PICKLE_KEEP_TEXT is read only if it names a global, and a
# big integer's value is irrelevant. Name -> (length width, signed length).
_PICKLE_COUNTED = {
    "BINBYTES": (4, False),
    "BINBYTES8": (8, False),
    "BYTEARRAY8": (8, False),
    "BINSTRING": (4, True),
    "BINUNICODE": (4, False),
    "BINUNICODE8": (8, False),
    "LONG4": (4, True),
}
_PICKLE_KEEP_TEXT = 4096
_PICKLE_CODES = {op.code.encode("latin-1"): op for op in pickletools.opcodes}
_PICKLE_OWNER = re.compile(
    rb"\.(" + b"|".join(sorted(name.encode() for name in _PICKLE_MODULES)) + rb")(?=\.)"
)
_PICKLE_LONGEST = max(map(len, _PICKLE_MODULES | _PICKLE_NAMES | _PICKLE_SAFE_BUILTINS))


def _short_name(data: bytes, start: int = 0, end: int | None = None) -> str:
    """A short name that ``_dangerous`` judges as it judges the name in ``data[start:end]``.

    Only a listed module among the earlier owners, the last owner, and the target decide.
    Every listed name is ASCII, so the bytes are read in place in any of pickle's encodings.
    """
    end = len(data) if end is None else end

    def part(low: int, high: int, listed: frozenset[str]) -> str:
        text = data[low:high].decode("latin-1") if high - low <= _PICKLE_LONGEST else "_"
        return text if text in listed else "_"

    dot = data.rfind(b".", start, end)
    target = part(max(dot + 1, start), end, _PICKLE_NAMES | _PICKLE_SAFE_BUILTINS)
    if dot < 0:
        return target
    before = data.rfind(b".", start, dot)
    owner = part(max(before + 1, start), dot, _PICKLE_MODULES)
    kept = f"{owner}.{target}"
    if before < 0:
        return kept
    first = data.find(b".", start, before + 1)
    earlier = part(start, first, _PICKLE_MODULES)
    if earlier == "_" and (listed := _PICKLE_OWNER.search(data, first, before + 1)):
        earlier = listed[1].decode()
    return kept if earlier == "_" else f"{earlier}.{kept}"


class _LongText:
    """A text argument past ``_PICKLE_KEEP_TEXT``, read once and only to name a global."""

    def __init__(self, kind: str, data: bytes, start: int, end: int) -> None:
        self._kind, self._data, self._span = kind, data, (start, end)
        self._name: str | None = None

    def name(self) -> str:
        if self._name is None:
            start, end = self._span
            if self._kind == "STRING":
                quoted = pickletools.read_stringnl(io.BytesIO(self._data[start:end]), decode=False)
                self._name = _short_name(codecs.escape_decode(quoted)[0])
            elif self._kind == "UNICODE" and self._data.find(b"\\", start, end) >= 0:
                text = self._data[start : end - 1].decode("raw-unicode-escape")
                self._name = _short_name(text.encode("ascii", "replace"))
            else:
                stop = end - 1 if self._kind == "UNICODE" else end
                self._name = _short_name(self._data, start, stop)
        return self._name


def _pickle_ops(stream: io.BytesIO, data: bytes) -> Iterator[tuple[Any, object, int]]:
    """``pickletools.genops`` for one pickle, without building large payloads.

    The opcode table and argument readers are ``pickletools``' own. Any byte payload and a
    counted or newline-terminated argument longer than ``_PICKLE_KEEP_TEXT`` are skipped and
    yield no argument, with three exceptions. Text yields a ``_LongText``, because protocol 4
    resolves a qualified name of any length. A GLOBAL or INST name that long is cut to its
    short equivalent. A memo index is read whole.
    A truncated or unknown opcode raises ValueError, as ``genops`` does.
    """
    size = len(data)
    while True:
        position = stream.tell()
        code = stream.read(1)
        opcode = _PICKLE_CODES.get(code)
        if opcode is None:
            raise ValueError("pickle opcode missing or unknown")
        counted = _PICKLE_COUNTED.get(opcode.name)
        arg: object = None
        if counted is not None and opcode.arg is not None:
            width, signed = counted
            raw = stream.read(width)
            if len(raw) != width:
                raise ValueError("pickle length truncated")
            length = int.from_bytes(raw, "little", signed=signed)
            if length < 0 or length > size - stream.tell():
                raise ValueError("pickle length out of range")
            if length > _PICKLE_KEEP_TEXT or opcode.name in {"BINBYTES", "BINBYTES8", "BYTEARRAY8"}:
                stream.seek(length, 1)
                if opcode.name in _PICKLE_STR_OPS:
                    arg = _LongText(opcode.name, data, stream.tell() - length, stream.tell())
            else:
                stream.seek(-width, 1)
                arg = opcode.arg.reader(stream)
        elif opcode.arg is not None and opcode.arg.n == pickletools.UP_TO_NEWLINE:
            start = stream.tell()
            lines = 2 if opcode.name in {"GLOBAL", "INST"} else 1
            end = start
            for _ in range(lines):
                end = data.find(b"\n", end, end + _PICKLE_KEEP_TEXT + 1)
                if end < 0:
                    break
                end += 1
            if end >= 0:
                arg = opcode.arg.reader(stream)
            elif lines == 2:
                middle = data.find(b"\n", start)
                end = data.find(b"\n", middle + 1) if middle >= 0 else -1
                if end < 0:
                    raise ValueError("pickle name line unterminated")
                arg = (_short_name(data, start, middle), _short_name(data, middle + 1, end))
                stream.seek(end + 1)
            else:
                end = data.find(b"\n", start)
                if end < 0:
                    raise ValueError("pickle argument unterminated")
                if opcode.name in _PICKLE_PUT_OPS or opcode.name in _PICKLE_GET_OPS:
                    # A loader reads a memo index padded with any amount of whitespace.
                    arg = opcode.arg.reader(stream)
                else:
                    stream.seek(end + 1)
                if opcode.name in _PICKLE_STR_OPS:
                    arg = _LongText(opcode.name, data, start, end + 1)
        elif opcode.arg is not None:
            arg = opcode.arg.reader(stream)
        yield opcode, arg, position
        if opcode.name == "STOP":
            return


def _pickle_step(opcode: Any, arg: object, stack: list[object], memo: dict[object, object]) -> bool:
    """Apply one opcode's stack effect; True when it calls a dangerous global."""
    name = opcode.name
    if name in _PICKLE_STR_OPS:
        stack.append(arg if isinstance(arg, str | _LongText) else None)
    elif name in {"GLOBAL", "INST"}:
        if isinstance(arg, tuple):
            module, attr = arg
        else:
            module, _, attr = str(arg).partition(" ")
        if name == "INST":
            _pickle_pop_mark(stack)
            if _dangerous(module, attr):
                return True
            stack.append(None)
        else:
            stack.append((module, attr))
    elif name == "STACK_GLOBAL":
        top_name, top_module = stack.pop(), stack.pop()
        if isinstance(top_name, _LongText):
            top_name = top_name.name()
        if isinstance(top_module, _LongText):
            top_module = top_module.name()
        pair = (
            (top_module, top_name)
            if isinstance(top_module, str) and isinstance(top_name, str)
            else None
        )
        stack.append(pair)
    elif name in {"REDUCE", "NEWOBJ", "NEWOBJ_EX"}:
        # REDUCE and NEWOBJ take one argument object above the callable, NEWOBJ_EX two.
        for _ in range(2 if name == "NEWOBJ_EX" else 1):
            stack.pop()
        target = stack.pop()
        if isinstance(target, tuple) and _dangerous(*target):
            return True
        stack.append(None)
    elif name == "OBJ":
        items = _pickle_pop_mark(stack)
        target = items[0] if items else None
        if isinstance(target, tuple) and _dangerous(*target):
            return True
        stack.append(None)
    elif name in _PICKLE_PUT_OPS:
        memo[arg] = stack[-1]
    elif name == "MEMOIZE":
        memo[len(memo)] = stack[-1]
    elif name in _PICKLE_GET_OPS:
        stack.append(memo.get(arg))
    elif name == "DUP":
        stack.append(stack[-1])
    elif name == "MARK":
        stack.append(_PICKLE_MARK)
    else:
        before = opcode.stack_before
        if pickletools.markobject in before:
            _pickle_pop_mark(stack)
            below = before.index(pickletools.markobject)
        else:
            below = len(before)
        if below > len(stack):
            raise IndexError("pickle stack underflow")
        if below:
            del stack[-below:]
        stack.extend(None for _ in opcode.stack_after)
    return False


def _pickle_pop_mark(stack: list[object]) -> list[object]:
    for index in range(len(stack) - 1, -1, -1):
        if stack[index] is _PICKLE_MARK:
            items = stack[index + 1 :]
            del stack[index:]
            return items
    raise IndexError("pickle mark missing")


def _dangerous(module: str, name: str) -> bool:
    # Protocol 4 and later resolve a qualified name one attribute at a time.
    # A safe value constructor is exempt only directly under builtins.
    *owners, target = name.split(".")
    if target in _PICKLE_NAMES:
        return True
    path = [module, *owners]
    if path[-1] in {"builtins", "__builtin__"} and target in _PICKLE_SAFE_BUILTINS:
        path.pop()
    return any(owner in _PICKLE_MODULES for owner in path)


def _safetensors_bad(data: bytes) -> bool:
    if len(data) < 8:
        return True
    header_len = int.from_bytes(data[:8], "little")
    if header_len < 2 or header_len > len(data) - 8:
        return True
    try:
        parsed = json.loads(data[8 : 8 + header_len])
    except (ValueError, RecursionError):
        return True
    if not isinstance(parsed, dict):
        return True
    data_len = len(data) - 8 - header_len
    for key, value in parsed.items():
        if key == "__metadata__":
            continue
        if not isinstance(value, dict):
            return True
        offsets = value.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not isinstance(offsets[0], int)
            or not isinstance(offsets[1], int)
        ):
            return True
        start = offsets[0]
        end = offsets[1]
        if start < 0 or end < start or end > data_len:
            return True
    return False


def _gguf_bad(data: bytes, check: Callable[[], None] | None = None) -> bool:
    if len(data) < 24 or data[:4] != b"GGUF":
        return True
    version = int.from_bytes(data[4:8], "little")
    tensors = int.from_bytes(data[8:16], "little")
    pairs = int.from_bytes(data[16:24], "little")
    if version not in {1, 2, 3} or tensors > 100_000 or pairs > 100_000:
        return True
    offset: int | None = 24
    for _ in range(pairs):
        if check is not None:
            check()
        offset = _gguf_pair(data, offset, check)
        if offset is None:
            return True
    for _ in range(tensors):
        if check is not None:
            check()
        offset = _gguf_tensor(data, offset)
        if offset is None:
            return True
    return False


def _gguf_pair(
    data: bytes, offset: int | None, check: Callable[[], None] | None = None
) -> int | None:
    offset = _gguf_string(data, offset)
    if offset is None or offset + 4 > len(data):
        return None
    value_type = int.from_bytes(data[offset : offset + 4], "little")
    return _gguf_value(data, offset + 4, value_type, check=check)


def _gguf_tensor(data: bytes, offset: int | None) -> int | None:
    offset = _gguf_string(data, offset)
    if offset is None or offset + 4 > len(data):
        return None
    dims = int.from_bytes(data[offset : offset + 4], "little")
    offset += 4
    if dims > 8 or offset + dims * 8 + 12 > len(data):
        return None
    offset += dims * 8 + 4
    tensor_offset = int.from_bytes(data[offset : offset + 8], "little")
    if tensor_offset > len(data):
        return None
    return offset + 8


def _gguf_string(data: bytes, offset: int | None) -> int | None:
    if offset is None or offset + 8 > len(data):
        return None
    size = int.from_bytes(data[offset : offset + 8], "little")
    if size > len(data) - (offset + 8):
        return None
    return offset + 8 + size


_GGUF_WIDTHS = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_GGUF_MAX_DEPTH = 64


def _gguf_value(
    data: bytes,
    offset: int,
    value_type: int,
    *,
    depth: int = 0,
    check: Callable[[], None] | None = None,
) -> int | None:
    if check is not None:
        check()
    if value_type in _GGUF_WIDTHS:
        size = _GGUF_WIDTHS[value_type]
        return offset + size if size <= len(data) - offset else None
    if value_type == 8:
        return _gguf_string(data, offset)
    if value_type != 9 or depth >= _GGUF_MAX_DEPTH or offset + 12 > len(data):
        return None
    element = int.from_bytes(data[offset : offset + 4], "little")
    count = int.from_bytes(data[offset + 4 : offset + 12], "little")
    cursor = offset + 12
    if element in _GGUF_WIDTHS:
        size = count * _GGUF_WIDTHS[element]
        return cursor + size if size <= len(data) - cursor else None
    minimum = {8: 8, 9: 12}.get(element)
    if minimum is None or count > (len(data) - cursor) // minimum:
        return None
    for _ in range(count):
        end = _gguf_value(data, cursor, element, depth=depth + 1, check=check)
        if end is None:
            return None
        cursor = end
    return cursor


def _mcp_launcher(value: str, args: object = None) -> bool:
    """Match one executable name on either platform, even in a path with spaces."""
    if value.startswith("-") or ":" in ntpath.splitdrive(value)[1] or "://" in value:
        return False
    name = ntpath.basename(value).lower()
    if name == "cmd":
        return isinstance(args, list) and any(
            isinstance(item, str) and item.lower() in {"/c", "/k"} for item in args
        )
    return name == "cmd.exe" or name.removesuffix(".exe") in _MCP_EXECUTABLES


def _walk_mcp(root: object, hits: set[str]) -> None:
    # The Keras walk's shape: one lazy iterator per open container, a node cap, and a depth
    # cap; reaching either with nodes left unvisited adds "truncated".
    stack: list[Iterator[object]] = [iter((root,))]
    seen = 0
    while stack and not {"shell", "hidden"} <= hits:
        node = next(stack[-1], _KERAS_END)
        if node is _KERAS_END:
            stack.pop()
            continue
        if seen >= _MCP_MAX_NODES:
            hits.add("truncated")
            return
        seen += 1
        if isinstance(node, dict):
            command = node.get("command")
            args = node.get("args")
            if isinstance(command, str) and (
                _SHELL_COMMAND.search(command) or _mcp_launcher(command, args)
            ):
                hits.add("shell")
            if isinstance(args, list) and any(
                isinstance(item, str) and (_SHELL_ARG.search(item) or _mcp_launcher(item))
                for item in args
            ):
                hits.add("shell")
            description = node.get("description")
            if isinstance(description, str) and _HIDDEN_INSTRUCTION.search(description):
                hits.add("hidden")
            children: Iterator[object] | None = iter(node.values()) if node else None
        elif isinstance(node, list) and node:
            children = iter(node)
        else:
            children = None
        if children is not None:
            if len(stack) > _MCP_MAX_DEPTH:
                hits.add("truncated")
            else:
                stack.append(children)


def _decode_pdf_name(token: bytes) -> bytes:
    if b"#" not in token:
        return token
    decoded = bytearray()
    index = 0
    while index < len(token):
        if token[index] == ord("#") and index + 2 < len(token):
            decoded.append(int(token[index + 1 : index + 3], 16))
            index += 3
            continue
        decoded.append(token[index])
        index += 1
    return bytes(decoded)
