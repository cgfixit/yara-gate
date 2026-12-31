"""Sniff a file from its bytes. The extension is never the type."""

import codecs
import re
import unicodedata
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Literal

OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


class Package(StrEnum):
    """A packaging convention a zip follows, by the part it lists. An office suite reaches a
    member of such a zip through a reference its document names, not by the member's name."""

    # Open Packaging Conventions (Word, Excel, PowerPoint): ``[Content_Types].xml``.
    OPC = "opc"
    # OpenDocument (LibreOffice and others): ``META-INF/manifest.xml``. LibreOffice 24.2
    # imports an embedded object from a package without ``mimetype`` but not from one
    # without the manifest.
    ODF = "odf"


ZIP = b"PK\x03\x04"
ZIP_EMPTY = b"PK\x05\x06"
PDF = b"%PDF"
ELF = b"\x7fELF"
MACHO = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)

# What an extension claims. OOXML is a zip. Legacy Office is OLE.
EXT_EXPECT: dict[str, str] = {
    ".pdf": "pdf",
    ".zip": "zip",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".docm": "zip",
    ".xlsm": "zip",
    ".pptm": "zip",
    # Other zip containers that a double-click opens or installs.
    ".jar": "zip",
    ".apk": "zip",
    ".appx": "zip",
    ".msix": "zip",
    ".appxbundle": "zip",
    ".msixbundle": "zip",
    ".xpi": "zip",
    ".vsix": "zip",
    ".nupkg": "zip",
    ".whl": "zip",
    ".epub": "zip",
    ".odt": "zip",
    ".ods": "zip",
    ".odp": "zip",
    ".doc": "ole",
    ".xls": "ole",
    ".ppt": "ole",
    ".exe": "pe",
    ".dll": "pe",
    ".scr": "pe",
    ".xll": "pe",
    ".cpl": "pe",
    ".ocx": "pe",
    ".sys": "pe",
    ".drv": "pe",
    ".efi": "pe",
    ".elf": "elf",
    ".txt": "text",
    ".md": "text",
    ".html": "text",
    ".htm": "text",
    ".json": "text",
    ".yaml": "text",
    ".yml": "text",
    ".csv": "text",
    ".svg": "text",
    ".xml": "text",
    ".rtf": "text",
    ".ini": "text",
    ".url": "text",
    ".scf": "text",
    ".reg": "text",
    ".ps1": "text",
    ".vbs": "text",
    ".js": "text",
    ".sh": "text",
    ".bat": "text",
    ".cmd": "text",
}

OFFICE_EXTS = {".doc", ".docm", ".dot", ".dotm", ".xls", ".xlsm", ".ppt", ".pptm", ".ppsm"}
DOCUMENT_SUFFIXES = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".heic",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".odt",
        ".ods",
        ".csv",
        ".txt",
        ".md",
        ".rtf",
        ".html",
        ".htm",
        ".svg",
        ".eml",
    }
)
_DECOY = r"pdf|png|jpe?g|gif|bmp|webp|heic|docx?|xlsx?|pptx?|odt|ods|csv|rtf|mp[34]|mov|one"
# A decoy suffix, optional padding, then a suffix that runs or opens something on its own.
# Plain text and HTML decoys pair only with binaries: names such as page.html.js are real code.
# Launchers: Windows script hosts and shortcuts, disk images that mount, app packages and
# ClickOnce or App Installer manifests that install, registry and setup files, Remote Desktop
# and theme files that reach a host when opened, and macOS scripts and packages.
_DOUBLE_EXT = re.compile(
    rf"(?i).*\.(?:(?:{_DECOY}|txt|html?)[\s._-]*\.(?:exe|dll|scr|app|com|pif|cpl|msi|xll)"
    rf"|(?:{_DECOY})[\s._-]*\.(?:lnk|url|scf|hta|js|jse|vbs|vbe|wsf|wsh|bat|cmd|ps1|msc|jar"
    r"|iso|img|vhdx?|msix(bundle)?|appx(bundle)?|application|appref-ms|reg|inf|chm|diagcab"
    r"|msp|mst|pkg|dmg|scpt|terminal|workflow|webloc"
    r"|desktop|command|library-ms|searchconnector-ms|rdp|theme|appinstaller))$"
)
# Directional and invisible controls that can reorder or hide part of a displayed name.
# ZWNJ and ZWJ are left out: Persian and Indic names use them.
_NAME_CONTROLS = re.compile(
    "[\u061c\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_EXECUTABLE_KINDS = frozenset({"pe", "elf", "macho"})


def double_extension(path: Path) -> bool:
    # NFKC folds a fullwidth dot (U+FF0E) in "Invoice．pdf.exe" to the ASCII dot Explorer shows.
    return _DOUBLE_EXT.match(unicodedata.normalize("NFKC", path.name)) is not None


def name_has_controls(name: str) -> bool:
    return _NAME_CONTROLS.search(name) is not None


def is_document_name(path: Path) -> bool:
    return path.suffix.lower() in DOCUMENT_SUFFIXES


def is_executable_kind(kind: str) -> bool:
    return kind in _EXECUTABLE_KINDS


def sniff(data: bytes) -> str:
    if data.startswith(OLE):
        return "ole"
    if data.startswith(ZIP) or data.startswith(ZIP_EMPTY):
        return "zip"
    if data.startswith(PDF):
        return "pdf"
    if _pe_at(data, 0):
        return "pe"
    if _elf_header(data, 0):
        return "elf"
    if _macho_header(data, 0):
        return "macho"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if mostly_text(data[:4096]) or utf16_encoding(data) is not None:
        return "text"
    return "unknown"


# Uncompressed images and Windows metafiles that Office embeds (word/media, ppt/media). Their
# pixels are raw sample values: a flat or grainy area in the base64 alphabet, or a run of
# bytes that spells a UTF-8 control, would otherwise read as text.
_RASTER_SUFFIXES = {
    ".bmp": "bmp",
    ".dib": "bmp",
    ".tif": "tiff",
    ".tiff": "tiff",
    ".emf": "emf",
    ".wmf": "wmf",
}
_BMP_DIB_SIZES = frozenset({12, 40, 52, 56, 64, 108, 124})


def raster_image(suffix: str, data: bytes) -> bool:
    """True when both the name and the bytes say uncompressed raster or metafile image.

    The name decides how a reader opens the file: a PHP or Python interpreter runs a script
    that starts with a valid BMP header, and a text editor shows it as text, so a raster
    header under any other suffix keeps every text and source check. ``sniff`` does not use
    this; the type it reports comes from the bytes alone.
    """
    expected = _RASTER_SUFFIXES.get(suffix.lower())
    return expected is not None and _raster_kind(data) == expected


def _raster_kind(data: bytes) -> str | None:
    """The image kind from a validated header, or None.

    Each check needs fields that ordinary text cannot hold (NUL bytes and small binary
    integers), so a text file that merely starts with ``BM`` or ``II*`` stays text.
    """
    if len(data) >= 30 and data.startswith(b"BM"):
        offset = int.from_bytes(data[10:14], "little")
        dib = int.from_bytes(data[14:18], "little")
        planes = data[22:24] if dib == 12 else data[26:28]
        if dib in _BMP_DIB_SIZES and 14 + dib <= offset <= len(data) and planes == b"\x01\x00":
            return "bmp"
    if len(data) >= 16 and data[:4] in (b"II*\x00", b"MM\x00*"):
        order: Literal["little", "big"] = "little" if data[0] == 0x49 else "big"
        if 8 <= int.from_bytes(data[4:8], order) < len(data):
            return "tiff"
    if len(data) >= 16 and data[:4] in (b"II+\x00", b"MM\x00+"):
        order = "little" if data[0] == 0x49 else "big"
        if int.from_bytes(data[4:6], order) == 8 and int.from_bytes(data[6:8], order) == 0:
            return "tiff"
    if (
        len(data) >= 88
        and data[:4] == b"\x01\x00\x00\x00"
        and data[40:44] == b" EMF"
        and 88 <= int.from_bytes(data[4:8], "little") <= len(data)
    ):
        return "emf"
    # A placeable WMF is a 22-byte header before the standard one.
    start = 22 if data.startswith(b"\xd7\xcd\xc6\x9a") else 0
    if (
        len(data) >= start + 18
        and data[start : start + 2] in (b"\x01\x00", b"\x02\x00")
        and data[start + 2 : start + 4] == b"\x09\x00"
        and data[start + 4 : start + 6] in (b"\x00\x01", b"\x00\x03")
    ):
        return "wmf"
    return None


def utf16_encoding(data: bytes) -> str | None:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    # Trim to whole code units: one trailing byte must not hide UTF-16 text.
    sample = data[: min(len(data), 4096) & ~1]
    if len(sample) < 4:
        return None
    encoding: str | None = None
    if sample[1::2].count(0) > len(sample) // 4:
        encoding = "utf-16le"
    elif sample[0::2].count(0) > len(sample) // 4:
        encoding = "utf-16be"
    if encoding is None:
        return None
    try:
        # The sample can end inside a surrogate pair; final=False keeps that half for later.
        text = codecs.getincrementaldecoder(encoding)().decode(sample, final=False)
    except UnicodeError:
        return None
    # isprintable() rejects every space separator but U+0020, including NBSP.
    if all(
        char.isprintable() or char in "\r\n\t" or unicodedata.category(char) in {"Cf", "Zs"}
        for char in text
    ):
        return encoding
    return None


def extension_kind(path: Path) -> str | None:
    return EXT_EXPECT.get(path.suffix.lower())


def mismatch(path: Path, kind: str) -> bool:
    expected = extension_kind(path)
    if expected is None:
        return False
    return expected != kind


# ESC opens the colour and cursor sequences of terminal output. A coloured log is text.
_ODD = bytes(i for i in range(32) if i < 9 or (i > 13 and i != 27))


def mostly_text(data: bytes) -> bool:
    """Fewer than 5% control bytes, using bounded scratch space even for a whole file."""
    odd = 0
    for start in range(0, len(data), 1 << 20):
        chunk = data[start : start + (1 << 20)]
        odd += len(chunk) - len(chunk.translate(None, _ODD))
        if odd * 20 >= len(data):
            return False
    return True


def _pe_at(data: bytes, offset: int) -> bool:
    if offset < 0 or offset + 0x40 > len(data):
        return False
    if data[offset : offset + 2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(data[offset + 0x3C : offset + 0x40], "little")
    if e_lfanew < 0x40 or e_lfanew > 0x400:
        return False
    pe = offset + e_lfanew
    return pe + 4 <= len(data) and data[pe : pe + 4] == b"PE\x00\x00"


# Candidate magics one search reads between two looks at the scan deadline.
_HEADER_CHECK_EVERY = 4096


def embedded_exec_offset(
    data: bytes, check: Callable[[], None] | None = None
) -> tuple[str, int] | None:
    """An executable header that does not start the file. ``check`` enforces the scan
    deadline: a file of magics with no header behind them is tried one candidate at a time."""
    found = _header_offset(data, b"MZ", _pe_at, check)
    if found is not None:
        return ("pe", found)
    found = _header_offset(data, ELF, _elf_header, check)
    if found is not None:
        return ("elf", found)
    for magic in MACHO:
        found = _header_offset(data, magic, _macho_header, check)
        if found is not None:
            return ("macho", found)
    return None


def _header_offset(
    data: bytes,
    magic: bytes,
    valid: Callable[[bytes, int], bool],
    check: Callable[[], None] | None,
) -> int | None:
    """The first ``magic`` past the file's start that ``valid`` accepts as a header."""
    start = 1
    tried = 0
    while True:
        found = data.find(magic, start)
        if found < 0:
            return None
        if valid(data, found):
            return found
        start = found + 1
        tried += 1
        if check is not None and tried % _HEADER_CHECK_EVERY == 0:
            check()


def _elf_header(data: bytes, offset: int) -> bool:
    if offset < 0 or offset + 16 > len(data) or data[offset : offset + 4] != ELF:
        return False
    return data[offset + 4] in (1, 2) and data[offset + 5] in (1, 2) and data[offset + 6] == 1


def _macho_header(data: bytes, offset: int) -> bool:
    if offset < 0 or offset + 28 > len(data):
        return False
    magic = data[offset : offset + 4]
    if magic not in MACHO:
        return False
    little = magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    wide = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    endian: Literal["little", "big"] = "little" if little else "big"
    header = 32 if wide else 28
    if offset + header > len(data):
        return False
    cputype = int.from_bytes(data[offset + 4 : offset + 8], endian, signed=True)
    if (cputype & 0xFF) not in (7, 12):
        return False
    filetype = int.from_bytes(data[offset + 12 : offset + 16], endian)
    ncmds = int.from_bytes(data[offset + 16 : offset + 20], endian)
    sizeofcmds = int.from_bytes(data[offset + 20 : offset + 24], endian)
    if not 1 <= filetype <= 12 or not 0 < ncmds <= 512:
        return False
    return sizeofcmds <= len(data) - (offset + header)
