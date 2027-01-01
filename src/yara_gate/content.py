"""Bounded in-memory content views. Member names are never extracted to disk."""

import array
import base64
import binascii
import bisect
import bz2
import codecs
import copy
import email
import email.errors
import email.header
import email.message
import email.parser
import email.policy
import functools
import gzip
import html
import io
import json
import lzma
import re
import stat
import struct
import tarfile
import time
import unicodedata
import urllib.parse
import zipfile
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO, Any, NamedTuple

from yara_gate.filetype import Package, mostly_text, raster_image, sniff, utf16_encoding
from yara_gate.heuristics import (
    _PDF_LEX,
    _PDF_VALUE_WINDOW,
    MAX_PDF_DEFINITIONS,
    PdfRawObjects,
    _decode_pdf_name,
    odf_flat_object_findings,
)
from yara_gate.jsonbounds import JsonLimit, check_json_structure
from yara_gate.models import COVERAGE_ORDER, CoverageReader, CoverageState, Finding

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_EXTRACT_BYTES = 500 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 3
MAX_MEMBERS = 1000
MAX_MIME_NODES = 2 * MAX_MEMBERS + 1
MAX_PDF_STREAMS = 2000
# A zip entry's Unix file type: none recorded, a regular file, or a directory. Anything else (a
# symlink, device, or FIFO) is what tar already refuses as an unsupported member.
_ZIP_PLAIN_MODES = frozenset((0, stat.S_IFREG, stat.S_IFDIR))
_DRIVE = re.compile(r"[A-Za-z]:")

# JSON string escapes. A surrogate pair is decoded as one character; a lone surrogate stays escaped.
_JSON_ESCAPE = re.compile(
    r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|\\u[0-9a-fA-F]{4}|\\[\"\\/bfnrt]"
)
_JSON_SIMPLE = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
# Letters that render like Latin letters (Unicode TR39 confusables for Cyrillic, Greek, and
# Armenian). They are
# folded only inside a token that already mixes Latin with another script, so Russian or Greek
# prose is left alone and "Ign\u043ere" (Cyrillic o) becomes "Ignore".
_CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0458": "j",
        "\u0455": "s",
        "\u04bb": "h",
        "\u0501": "d",
        "\u0585": "o",
        "\u0555": "O",
        "\u057d": "u",
        "\u054d": "U",
        "\u0570": "h",
        "\u0578": "n",
        "\u0581": "g",
        "\u054f": "S",
        "\u051b": "q",
        "\u051d": "w",
        "\u0405": "S",
        "\u0406": "I",
        "\u0408": "J",
        "\u04c0": "I",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a7": "X",
        "\u03a5": "Y",
        "\u0396": "Z",
    }
)
# Digits and symbols that stand in for letters, folded only inside a token that also has letters.
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
# Unambiguous Latin small capitals used by small-text generators; phonetic variants stay put.
_SMALL_CAPS = str.maketrans(
    "\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f"
    "\u1d0d\u0274\u1d0f\u1d18\u0280\ua731\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22",
    "abcdefghijklmnoprstuvwyz",
)
# Letter symbols that NFKC leaves alone (negative circled, negative squared, and regional
# indicator capitals A to Z, and the IPA letters TR39 lists as look-alikes of g, a, i, and j),
# read as letters. Turkish dotless and dotted I stay: the fold keeps native letters.
_LETTER_SYMBOLS: dict[int, str | None] = {
    **{start + k: chr(65 + k) for start in (0x1F150, 0x1F170, 0x1F1E6) for k in range(26)},
    0x261: "g",
    0x251: "a",
    0x269: "i",
    0x237: "j",
}
# Read before NFKC, which would compose "<" and a solidus overlay into "≮" or turn a
# parenthesized letter into "(a)": combining marks that decorate a letter in no orthography
# (strikethrough, underline, overline, solidus and vertical overlays, enclosing shapes), which
# "fancy text" generators put after every letter, are removed, and parenthesized small letters
# read as letters.
_DECORATION: dict[int, str | None] = {
    **dict.fromkeys((0x305, *range(0x332, 0x339), 0x33F, 0x20D2, 0x20D3, *range(0x20DD, 0x20E1))),
    **dict.fromkeys(range(0x20E2, 0x20E7)),
    **{0x249C + k: chr(97 + k) for k in range(26)},
}
_MARK = "\u0300-\u036f\u0483-\u0489\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
_DECORATED = re.compile("[" + "".join(map(chr, _DECORATION)) + "]")
_COMBINING = re.compile(f"[{_MARK}]")
_BETWEEN_MARKS = "\u00ad\u200b-\u200f\u2060-\u2064\ufe00-\ufe0f"
# A letter carrying three or more combining marks (zalgo text), counted before NFKC composes any
# and through the format controls a generator puts between them. Vietnamese, Yoruba, and Navajo
# put at most two on a letter, so the marks are dropped.
_STACKED_MARKS = re.compile(
    f"([^\\W\\d_])(?:[{_BETWEEN_MARKS}]*+[{_MARK}]){{3,}}+[{_BETWEEN_MARKS}]*+"
)
# The same combining mark after each of four or more letters in a row (words may be split by
# spaces or punctuation, which may carry the mark too): a decoration, whichever mark a
# generator chose.
_UNIFORM_MARK = re.compile(f"[^\\W\\d_]([{_MARK}])(?:(?:[ \\t.,'!?:;-]\\1?)*+[^\\W\\d_]\\1){{3,}}+")
# A whole word that holds a non-ASCII letter or digit: eligible for script or Cyrillic case
# folding. An ASCII word fails at its first character after the lazy prefix, so this is linear.
_NON_ASCII_WORD = re.compile(r"(?<![^\W_])[^\W_]*?[^\W_\x00-\x7f][^\W_]*")
# A maximal run of letters, digits, @, and $ that holds at least one of 0134578@$. The match
# starts only at a run's first character, so a run is read from one start and not rescanned from
# every position inside it. Every repeat is a single character class: the regex engine runs
# those in constant memory, whereas a repeated group with an alternation saves backtracking state
# per character (about 114 bytes each, over 7 GB for a 67-million-character token).
_LEET_TOKEN = re.compile(r"(?<![^\W_])[^\W_]*[0134578@$][^\W_@$]*(?:[0134578@$][^\W_@$]*)*")
# Four or more single letters separated by one space, dot, dash, underscore, or asterisk.
_SPACED = re.compile(r"(?<![^\W_])(?:[^\W\d_][ .\-_*]){3,}[^\W\d_](?![^\W_])")
_SPACERS = re.compile(r"[ .\-_*]")
# A run of single letters, each one to three spacers from the next. The lookbehinds refuse a start
# one to three spacers after a single letter, so a match starts only at a run's first letter, even
# after a word ("Please i-g-n-o-r-e"), and the possessive repeats give nothing back: every
# character is read once, and 4 MiB of "a " is one match, not one per letter.
_SPACED_RUN = re.compile(
    r"(?<![^\W_])(?<!(?<![^\W_])[^\W\d_][ .\-_*])(?<!(?<![^\W_])[^\W\d_][ .\-_*]{2})"
    r"(?<!(?<![^\W_])[^\W\d_][ .\-_*]{3})"
    r"[^\W\d_](?![^\W_])(?:[ .\-_*]{1,3}+[^\W\d_](?![^\W_])){3,}+"
)
_RUN_GAP = re.compile(r"[ .\-_*]{1,3}")
_SPACER_MARK = re.compile(r"[.\-_*]")
# Within a letter-spaced run (single letters, gaps of one to three spacers): a gap that holds a
# space, a gap of marks alone between two letters, a gap of two or three spaces, a single space
# between two letters, and words of two and of four letters once the gaps are read.
_MARKED_BREAK = re.compile(r"[.\-_*]*+ [ .\-_*]*+")
_MARKED_JOIN = re.compile(r"[^ .\-_*][.\-_*]{1,3}+[^ .\-_*]")
_SPACE_BREAK = re.compile(r"  {1,2}")
_SPACE_JOIN = re.compile(r" ")
_SINGLE_SPACE = re.compile(r"[^ ] [^ ]")
_LONG_WORD = re.compile(r"[^ ]{2,}+")
_WORD_OF_FOUR = re.compile(r"[^ ]{4}")
_RUN_SLICE = 64 * 1024
# Two single letters two or three spaces apart, or joined by a dot, dash, underscore, or asterisk:
# a run holds a word break only if it holds one of these.
_SPACED_BREAK = re.compile(r"(?<![^\W_])[^\W\d_](?: {2,3}|[.\-_*][ .\-_*]{0,2})[^\W\d_](?![^\W_])")
# A hyphen after a letter at a line end, before a lowercase letter on the next line.
_HYPHEN_WRAP = re.compile(r"(?<=[A-Za-z])-[ \t]*+\r?\n[ \t]*+(?=[a-z])")
# Control characters other than tab, CR, and LF, which is what the Cc filter removes from ASCII.
# A terminal moves to the next line at VT and FF, so they become a line feed, not nothing:
# "Ignore<VT>all" is two words on two lines to the reader, never "Ignoreall".
_ASCII_CONTROL = re.compile(r"[\x00-\x1f]")
_ASCII_CONTROL_DELETE: dict[int, str | None] = {
    **dict.fromkeys([*range(0, 9), *range(14, 32), 127]),
    **dict.fromkeys((11, 12), "\n"),
}
# Every format (Cf) and control (Cc) character other than tab, LF, and CR, the variation
# selectors (U+FE00-FE0F, U+E0100-E01EF, and the Mongolian free variation selectors), and the
# combining grapheme joiner U+034F, in Unicode 15.0 (Python 3.12): what text-folded removes.
# Chromium draws each of the marks with no width. VT, FF, and NEL (U+0085) are line breaks to
# a terminal, so they become a line feed. One str.translate replaces a per-character category
# lookup; tests/test_text_fast_paths.py compares the table with unicodedata for every code point.
_FOLD_DELETE_RANGES = (
    (0x0, 0x8), (0xE, 0x1F), (0x7F, 0x84), (0x86, 0x9F), (0xAD, 0xAD), (0x34F, 0x34F),
    (0x600, 0x605), (0x61C, 0x61C), (0x6DD, 0x6DD), (0x70F, 0x70F), (0x890, 0x891),
    (0x8E2, 0x8E2), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064),
    (0x2066, 0x206F), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD),
    (0x110CD, 0x110CD), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001), (0xE0020, 0xE007F), (0xE0100, 0xE01EF),
)  # fmt: skip
FOLD_LINE_BREAKS = (0xB, 0xC, 0x85)
FOLD_DELETE: dict[int, str | None] = {
    **dict.fromkeys(code for start, stop in _FOLD_DELETE_RANGES for code in range(start, stop + 1)),
    **dict.fromkeys(FOLD_LINE_BREAKS, "\n"),
}

# Office XML parts whose text a reader sees, by the name an office suite gives them. Word splits
# a sentence across runs on any formatting or proofing boundary, so the joined text is what the
# lexical rules need. A package may name a part anything ([Content_Types].xml and the
# relationships say what it is), so a part these names do not know is read by its root element
# (``_OOXML_ROOT_ROLE``).
_OOXML_TEXT_PART = re.compile(
    r"(?i)^(word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml"
    r"|xl/sharedStrings\.xml|ppt/(slides|notesSlides)/[^/]+\.xml)$"
)
# Parts whose runs are joined but whose hidden runs are not read: text a renderer draws on a
# slide from its layout and master, a SmartArt diagram's and a chart's text, a text box on a
# worksheet, and Word's building blocks. The hidden-text reader resolves a run's own
# properties in the body parts above; these inherit theirs from places it does not follow.
_OOXML_DRAWN_PART = re.compile(
    r"(?i)^(ppt/(slideLayouts|slideMasters)/[^/]+\.xml"
    r"|(word|xl|ppt)/(charts/chart|diagrams/(data|drawing))[^/]*\.xml"
    r"|xl/drawings/drawing[^/]*\.xml|word/glossary/document\.xml)$"
)
# A text run (its prefix and text), a paragraph or shared-string end, a Word or DrawingML
# break, a Word tab, a phonetic run's start or end, or a paragraph or shared-string start, in
# document order, after ``_office_prefixes`` has written every element of an Office namespace
# under the prefix matched here. Attributes are possessive and
# never cross a "<" or a ">": a run tag that does not close costs one attempt that ends at the
# next tag, where an open-ended ``[^>]*`` rescanned the rest of the part from every such tag.
# ``plain_xml`` has already taken ">" out of attribute values. An end tag may hold white space
# before its ">" (XML 1.0, production 42), and every parser reads through it.
_OOXML_TOKEN = re.compile(
    rb"<((?:w:|a:)?)t(?:\s[^<>]*+)?>([^<]*+)</(?:w:|a:)?t\s*+>"
    rb"|</(?:w:p|a:p|si)\s*+>"
    rb"|<(?:w:(?:br|cr)|a:br)\b[^<>]*+>"
    rb"|<w:tab\b[^<>]*+>"
    rb"|<(/?)rPh\b[^<>]*+>"
    rb"|<((?:w:|a:)p|si)(?=[\s/>])[^<>]*+>"
)
# Paragraphs open inside one another whose runs are told apart: a text box in a table cell in
# a text box is four. Deeper ones are joined as they always were.
_MAX_PARAGRAPH_NESTING = 64

_PDF_STREAM = re.compile(rb"stream\r?\n")
_PDF_END = re.compile(rb"\r?\n?endstream")
# An indirect object header. The stream dictionary is the one value between it and ``stream``.
_PDF_OBJ = re.compile(
    rb"(?<![0-9])[0-9]+[\x00\t\n\f\r ]+[0-9]+[\x00\t\n\f\r ]+obj(?![^\x00\t\n\f\r /<>\[\]()%{}])"
)
_PDF_DICT_WINDOW = 4096
# Keywords that end an object; matched as whole tokens, never inside a comment, string, or name.
_PDF_OBJ_END = frozenset((b"endobj", b"stream"))
_PDF_MAX_NESTING = 64
_PDF_INT = re.compile(rb"[+-]?[0-9]+")
MAX_OBJSTM_OBJECTS = 100_000
# Filter names, including the inline-image abbreviations readers also accept in a stream.
_PDF_FLATE_NAMES = frozenset({b"/FlateDecode", b"/Fl"})
_PDF_ASCII_STAGES = frozenset({b"/ASCIIHexDecode", b"/AHx", b"/ASCII85Decode", b"/A85"})
# The deadline is checked after this many bytes of predictor work, inside rows as well.
_PREDICTOR_CHECK = 1 << 16
# Stream filters this view decodes, by full name and by the abbreviation readers also accept.
# LZWDecode and RunLengthDecode have no stdlib decoder, and a pure-Python one cannot cover a
# 100 MB stream within the deadline, so they are decoded only for a stream that is not an
# image and whose encoded bytes are under ``MAX_LZW_BYTES`` or ``MAX_RUN_LENGTH_BYTES``; any
# other chain that needs one stays out of the view, as before.
_PDF_FLATE = b"/FlateDecode"
_PDF_HEX = b"/ASCIIHexDecode"
_PDF_A85 = b"/ASCII85Decode"
_PDF_LZW = b"/LZWDecode"
_PDF_RUN_LENGTH = b"/RunLengthDecode"
_PDF_FILTERS = {
    _PDF_FLATE: _PDF_FLATE,
    b"/Fl": _PDF_FLATE,
    _PDF_HEX: _PDF_HEX,
    b"/AHx": _PDF_HEX,
    _PDF_A85: _PDF_A85,
    b"/A85": _PDF_A85,
    _PDF_LZW: _PDF_LZW,
    b"/LZW": _PDF_LZW,
    _PDF_RUN_LENGTH: _PDF_RUN_LENGTH,
    b"/RL": _PDF_RUN_LENGTH,
}
# The filters that end a decoded chain; ASCII stages may come before one of them.
_PDF_TERMINALS = frozenset({_PDF_FLATE, _PDF_LZW, _PDF_RUN_LENGTH})
MAX_LZW_BYTES = 2 * 1024 * 1024
MAX_RUN_LENGTH_BYTES = 8 * 1024 * 1024
# LZW and RunLength output is charged to the limits each time it grows by this much, so a short
# stream that expands far cannot allocate past them before a check sees it.
_CHARGE_BYTES = 64 * 1024
_PDF_WHITESPACE = b"\x00\t\n\f\r "
_PDF_NOT_HEX = re.compile(rb"[^0-9A-Fa-f]+")
# Whole ASCII85 groups, up to 64 KB of output: ``z`` where a group starts, otherwise five bytes.
_PDF_A85_GROUPS = re.compile(rb"(?:z|[^z][\x00-\xff]{4}){1,16384}")
_PDF_A85_DIGITS = re.compile(rb"[!-uz]*")
_PDF_CHUNK = 64 * 1024
# A parsed PDF object: a token, an array, a dictionary keyed by decoded name, or a reference.
type PdfValue = bytes | list[PdfValue] | dict[bytes, PdfValue] | tuple[int, int]

# A mail message: header lines, a Content-Type, and one more message header. It is opened when
# a mail reader shows something other than its bytes: a multipart body, a body in a transfer
# encoding, an HTML body, or a text body in a charset other than UTF-8. A reader's mail client
# shows the decoded parts, so they are scanned as members; the raw message is scanned as well.
_MIME_FIRST_LINE = re.compile(rb"\A(?:[A-Za-z][A-Za-z0-9-]*:[ \t]|From )")
_MIME_HEADER_NAME = re.compile(rb"(?m)^([A-Za-z][A-Za-z0-9-]*):")
_MIME_BLANK = re.compile(rb"\r?\n\r?\n")
_MIME_ENCODED = re.compile(rb"content-transfer-encoding:[ \t]*(base64|quoted-printable)")
_MIME_MESSAGE_HEADERS = frozenset(
    {b"mime-version", b"from", b"subject", b"message-id", b"received"}
)
_MIME_PART_SUFFIX = {"text/plain": ".txt", "text/html": ".html", "text/csv": ".csv"}
# The header block is read this far. Relay, ARC, and DKIM headers put the Content-Type of
# ordinary mail past 8 KiB, and a mail reader has no such limit.
_MIME_HEADER_BYTES = 64 * 1024
# The header block as Python's mail parser reads it: lines that start with a field name and a
# colon, a ``From `` envelope line, or folding white space. It ends at the first other line,
# which is the blank line (CRLF, LF, or CR alone) or, in a message with none, the body's first
# line. Possessive, and a line that fails ends the match, so the window is read once.
_MIME_HEADER_BLOCK = re.compile(rb"(?:(?:From |[!-9;-~]*:|[ \t])[^\r\n]*(?:\r\n?|\n|\Z))*+")
# A field name at the start of a line, where a line may end with CR alone.
_MIME_BLOCK_NAME = re.compile(rb"(?:\A|[\r\n])([a-z][a-z0-9-]*):")
# A message whose first 8 KiB names a multipart body or an encoded part holds its base64 as
# parts, which are decoded as members; ``text_views`` leaves the raw base64 runs to them.
_MIME_PARTS_BYTES = 8192
# The transfer encodings Python's email package decodes; a body under any other name is read
# as written.
_MIME_DECODED = frozenset({"base64", "quoted-printable", "x-uuencode", "uuencode", "uue", "x-uue"})
# A Content-Transfer-Encoding token ends at white space or an RFC 2045 special character.
_MIME_TOKEN = re.compile(r"[^ \t()<>@,;:\\\"/\[\]?=]*")
# A media type past any comment, in quotes or not: ``text/html (x)`` and ``"text/html"``.
_MIME_MEDIA_TYPE = re.compile(r"\"?([^ \t()<>@,;:\\\"/\[\]?=]+/[^ \t()<>@,;:\\\"/\[\]?=]+)")
# Inside an RFC 5322 comment only these characters change where it ends.
_MIME_COMMENT_MARK = re.compile(r"[()\\]")
# The charsets a part is kept in: what the lexical rules read, and UTF-16, which a unit that
# starts with a byte order mark is decoded from.
_MIME_KEPT_CHARSETS = frozenset(
    {"", "utf-8", "utf8", "us-ascii", "ascii", "utf-16", "utf-16le", "utf-16be"}
)
# Codecs whose text is already what the lexical rules read, and none.
_MIME_UTF8_CODECS = frozenset({"", "utf-8", "ascii"})
# Text codecs Python has that are not charsets. No mail client reads a body through one, so
# none is a reason to open a message.
_MIME_NOT_CHARSETS = frozenset(
    {"punycode", "idna", "unicode-escape", "raw-unicode-escape", "undefined"}
)
# Python decodes punycode in quadratic time (256 KiB: 3 s). A part declared in it is read
# through it up to this size; a larger one is unread, which is incomplete.
_MIME_PUNYCODE_BYTES = 16 * 1024
# The single-byte charsets that hold a directional mark (and windows-1256 the zero-width
# joiners) as one byte. Ordinary Hebrew, Arabic, and Persian mail and web pages carry those
# marks. In the bytes as written they are not the invisible characters the rules note; in a
# part or page transcoded whole they would be, on text that is ordinary. So
# ``_mime_newly_read`` and ``decoded_text`` transcode without them: they have no width, and
# the words either side of one stay apart.
_MARK_CODECS = frozenset({"cp1255", "cp1256", "iso8859-8"})
_MARKS = dict.fromkeys((0x200C, 0x200D, 0x200E, 0x200F))
# A unit that starts with a byte order mark and then does not decode makes the scan
# incomplete, and Python's own mail generator writes such bodies (it joins the encoded lines
# with ASCII line ends). ``_mime_members`` says what a part in one of these is read as.
_MIME_WIDE_CODECS = ("utf-16", "utf-32")


class ContentLimit(Exception):
    """Inspection did not cover all required content."""


@dataclass(frozen=True)
class _OfficeReadings:
    """One part as the Office readers take it (``_office_readings``)."""

    # Every element of an Office namespace under the prefix the readers' patterns match.
    resolved: bytes
    # The part as it is written, or None where that is the same bytes.
    written: bytes | None
    # True when the two differ only in SpreadsheetML elements moved from ``x:`` to no prefix.
    moved_from_x_only: bool


@dataclass
class _OfficePart:
    """What the Office readers worked out about one unit. Four readers ask about each unit in
    turn; the part is resolved once and each of them reads the same bytes."""

    name: str
    # The unit's bytes are held, not their id, so the answer is never another part's.
    data: bytes
    roles: tuple[str, ...]
    utf8: bytes | None = None
    readings: _OfficeReadings | None = None


@dataclass
class Budget:
    deadline: float
    expanded: int = 0
    members: int = 0
    # The last part the Office readers looked at. It is kept until the next unit is asked about.
    office_part: _OfficePart | None = field(default=None, repr=False, compare=False)
    web_json_chars: int = 0
    web_json_blocks: int = 0
    web_tool_chars: int = 0
    web_tool_fields: int = 0
    web_json_skips: dict[str, int] = field(default_factory=dict)
    # The unit the scanner is reading, by member path, so a reader called for it more than
    # once records one state. Container readers name their own unit instead.
    unit_key: tuple[str, ...] = ()
    covered: dict[tuple[CoverageReader, tuple[str, ...]], CoverageState] = field(
        default_factory=dict
    )

    def cover(
        self,
        reader: CoverageReader,
        state: CoverageState,
        key: tuple[str, ...] | None = None,
    ) -> None:
        """Record how ``reader`` left a unit; a unit keeps the worst state it was given."""
        slot = (reader, self.unit_key if key is None else key)
        held = self.covered.get(slot)
        if held is None or COVERAGE_ORDER.index(state) > COVERAGE_ORDER.index(held):
            self.covered[slot] = state

    def coverage(self) -> dict[str, dict[str, int]]:
        """Units per reader and state, readers and states in their declared order."""
        counts: dict[str, dict[str, int]] = {}
        for reader in CoverageReader:
            states = [state for (name, _), state in self.covered.items() if name is reader]
            if states:
                counts[reader.value] = {
                    state.value: states.count(state) for state in COVERAGE_ORDER if state in states
                }
        return counts

    def check(self) -> None:
        if time.monotonic() >= self.deadline:
            raise ContentLimit("timeout")

    def member(self) -> None:
        self.check()
        self.members += 1
        if self.members > MAX_MEMBERS:
            raise ContentLimit("archive members exceed 1000")

    def read(self, stream: IO[bytes] | gzip.GzipFile) -> bytes:
        output = bytearray()
        while True:
            self.check()
            remaining = min(MAX_FILE_BYTES - len(output), MAX_EXTRACT_BYTES - self.expanded)
            chunk = stream.read(min(64 * 1024, remaining + 1))
            if not chunk:
                return bytes(output)
            self.expanded += len(chunk)
            if self.expanded > MAX_EXTRACT_BYTES:
                raise ContentLimit("extracted size exceeds 500MB")
            output.extend(chunk)
            if len(output) > MAX_FILE_BYTES:
                raise ContentLimit("archive member exceeds 100MB")


@dataclass(frozen=True)
class ContentUnit:
    name: str
    data: bytes
    # Ordinals identify members without exposing their potentially sensitive names.
    member_path: tuple[str, ...] = ()
    # True for the body of a mail message opened only for that body: the bytes the parent unit
    # holds, read a second time, so a finding both readings share is reported once.
    reread: bool = False
    # The packaging conventions the member's zip follows (``Package``): a part an office suite
    # reaches by a reference its document names, not by the member's name. Empty outside one.
    package: frozenset[Package] = frozenset()


# A bzip2 stream: the header, then the first block's magic or the empty-stream end marker.
_BZIP2 = re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)")
# A newc or crc cpio header: the magic and thirteen 8-digit hex fields.
_CPIO_NEWC = re.compile(rb"07070[12][0-9A-Fa-f]{104}")
_ZERO_PADDING = re.compile(rb"\0*")
_AR_MAGIC = b"!<arch>\n"


# An lzip member header: the magic, version 1, and a dictionary of 4 KiB to 512 MiB.
_LZIP = re.compile(
    rb"LZIP\x01[\x0c-\x1d\x2c-\x3d\x4c-\x5d\x6c-\x7d\x8c-\x9d\xac-\xbd\xcc-\xdd\xec-\xfd]"
)


def _lzma_alone(data: bytes) -> bool:
    """True when ``data`` starts with the 13-byte header of a ``.lzma`` file and its first byte.

    The header holds no magic, so the test is the one ``xz`` makes before it decodes one:
    properties liblzma accepts (lc + lp at most 4), a dictionary of 2^n or 2^n + 2^(n-1)
    bytes, and a size that is unknown or under 256 GiB. The range coder's first byte is 0.
    """
    if len(data) < 14 or data[0] >= 225 or data[13] != 0:
        return False
    if data[0] % 9 + data[0] // 9 % 5 > 4:
        return False
    dictionary = int.from_bytes(data[1:5], "little")
    shift = dictionary.bit_length() - 1
    if dictionary != 0xFFFFFFFF and (
        dictionary < 4096 or dictionary not in (1 << shift, 3 << (shift - 1))
    ):
        return False
    length = int.from_bytes(data[5:13], "little")
    return length == (1 << 64) - 1 or length < 1 << 38


def _whole_zlib(data: bytes) -> bool:
    """True when ``data`` starts with a zlib stream (RFC 1950) that inflates to its end.

    Its 2-byte header is also ordinary text (``x^``), so the stream is opened only when it
    decodes through its checksum. Text that begins with a valid header never did on 120,000
    samples; a stream cut short is read as its bytes, as before.
    """
    if len(data) < 6 or data[0] & 0x8F != 0x08 or data[1] & 0x20 or (data[0] << 8 | data[1]) % 31:
        return False
    stream = _Inflate(data, 0, None, zlib.MAX_WBITS)
    seen = 0
    try:
        while seen <= MAX_FILE_BYTES and (piece := stream.read(1 << 20)):
            seen += len(piece)
    except zlib.error:
        return False
    return True


def archive_kind(data: bytes, budget: Budget | None = None) -> str | None:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if _BZIP2.match(data):
        return "bzip2"
    if _LZIP.match(data):
        return "lzip"
    if _lzma_alone(data):
        return "lzma"
    if _whole_zlib(data):
        return "zlib"
    if data.startswith(_AR_MAGIC):
        return "ar"
    if _CPIO_NEWC.match(data):
        return "cpio"
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    if _v7_tar(data):
        return "tar"
    # A unit has one kind. A message that names its parts in its first 8 KiB is mail even with
    # a zip archive appended. A message opened for longer headers or for its one body is the
    # archive when one ends it: an unzip tool opens that archive whatever precedes it, and its
    # members must not go unread because the bytes in front of them are also mail.
    if _mime_parts_are_members(data):
        return "mime"
    if _trailing_zip(data, budget):
        return "zip"
    if _mime_message(data):
        return "mime"
    return None


_ZIP_END = b"PK\x05\x06"
_ZIP_END_SIZE = 22
_ZIP_LOCAL_SIZE = 30
MAX_ZIP_ARCHIVES = 16
MAX_ZIP_END_RECORDS = 64


def _v7_tar(data: bytes) -> bool:
    """True when ``data`` starts with a tar header that has no ``ustar`` magic (Unix V7 tar).

    GNU tar and Python's ``tarfile`` extract such an archive; it carries no magic, so the test
    is the one ``tarfile`` itself makes: the first block parses as a header, with a name, and
    its checksum matches. Data that passes is read as the tar those unpackers take it for.
    """
    if len(data) < tarfile.BLOCKSIZE or not any(data[: tarfile.BLOCKSIZE]):
        return False
    try:
        info = tarfile.TarInfo.frombuf(data[: tarfile.BLOCKSIZE], "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        return False
    return bool(info.name)


def _trailing_zip(data: bytes, budget: Budget | None = None) -> bool:
    """True when a zip archive ends ``data`` that does not start with one.

    A PDF, image, or script with an archive appended is still a zip to an unzip tool, and a
    Python zipapp starts with a ``#!`` line. Only the members are read; the shape itself is not
    a finding.
    """
    if _ZIP_END not in data[-(0xFFFF + _ZIP_END_SIZE) :]:
        return False
    # Not readable as a zip, so not one: the bytes stay a single unit, as before.
    opened = _open_zip(data, budget)
    if opened is None:
        return False
    with opened:
        return bool(opened.infolist())


def _zip_archives(data: bytes, budget: Budget) -> Iterator[zipfile.ZipFile]:
    """Each zip archive in ``data``, open while its members are read.

    ``zipfile`` reads the archive whose end record comes last. Concatenated archives put
    another before it, and 7-Zip opens the first, so every earlier end record outside the
    members already read is tried as an archive of its own. A record inside a member's bytes
    belongs to a stored nested zip, which is read as that member. The main archive's errors
    propagate as before; an earlier record that does not open is ignored.
    """
    _zip_preflight(data, budget)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        covered = _zip_spans(data, archive)
        position = archive.start_dir
        yield archive
    starts = {position}
    tried = 0
    while True:
        position = data.rfind(_ZIP_END, 0, position)
        if position < 0:
            return
        budget.check()
        span = next((start for start, stop in covered if start <= position < stop), None)
        if span is not None:
            position = span
            continue
        tried += 1
        if tried > MAX_ZIP_END_RECORDS:
            raise ContentLimit("zip end records exceed 64")
        comment = int.from_bytes(data[position + 20 : position + 22], "little")
        end = position + _ZIP_END_SIZE + comment
        if end > len(data):
            continue
        earlier = _open_zip(data[:end], budget)
        if earlier is None:
            continue
        with earlier:
            if not earlier.infolist() or earlier.start_dir in starts:
                continue
            if len(starts) >= MAX_ZIP_ARCHIVES:
                raise ContentLimit("zip archives exceed 16")
            starts.add(earlier.start_dir)
            covered.extend(_zip_spans(data, earlier))
            yield earlier


_ZIP_LOCAL = b"PK\x03\x04"
_ZIP_LOCAL_HEADER = struct.Struct("<4sHHHHHIIIHH")


def _unlisted_zip_entries(
    data: bytes,
    covered: list[tuple[int, int]],
    base: int,
    budget: Budget,
    key: tuple[str, ...] = (),
) -> Iterator[tuple[int, str, bytes]]:
    """Entries whose local header no directory record lists, as a streaming unzipper reads them.

    ``zipfile`` and Info-ZIP read the members the central directory names. Java's
    ``ZipInputStream``, stream-unzip, and other streaming readers walk local headers from the
    start, so an entry placed before a valid archive, or between its members, is extracted by
    them and was never read here. The bytes no listed member or directory covers are searched
    for local headers. A header counts only when it is a stored or deflated entry whose name
    and data fit in the file and whose data inflates; anything else is ordinary bytes. Each
    entry is a member like a listed one: same budget, count, name, size, and encryption checks.
    """
    spans = sorted(covered)
    position = 0
    for start, stop in [*spans, (len(data), len(data))]:
        while position < start:
            budget.check()
            found = data.find(_ZIP_LOCAL, position, start)
            if found < 0:
                break
            entry = _local_entry(data, found)
            if entry is None:
                position = found + 1
                continue
            name, flags, method, data_start, size = entry
            budget.member()
            _check_member_name(name)
            if flags & 1:
                raise ContentLimit("archive unreadable or encrypted")
            inflate: _Inflate | None = None
            stream: IO[bytes]
            if method == 0:
                stream = io.BytesIO(data[data_start : data_start + size])
            else:
                inflate = _Inflate(data, data_start, None if flags & 8 else data_start + size)
                stream = io.BufferedReader(inflate)
            try:
                body = budget.read(stream)
            except zlib.error:
                # An entry a streaming unzipper would try and fail on: its bytes stay scanned
                # only as part of the archive.
                budget.cover(CoverageReader.archive, CoverageState.parse_failed, key)
                position = found + 1
                continue
            end = data_start + size if inflate is None or not flags & 8 else inflate.tell_input()
            position = max(end, found + 1)
            if not name.endswith("/"):
                yield base, name, body
                base += 1
        position = max(position, stop)


def _local_entry(data: bytes, offset: int) -> tuple[str, int, int, int, int] | None:
    """(name, flags, method, data start, compressed size) of a local header, or None."""
    if offset + _ZIP_LOCAL_HEADER.size > len(data):
        return None
    (_, _, flags, method, _, _, _, size, _, name_len, extra_len) = _ZIP_LOCAL_HEADER.unpack_from(
        data, offset
    )
    if method not in (0, 8) or not 0 < name_len <= 1024:
        return None
    # A stored entry with a data descriptor has no size to read it by; streaming readers refuse it.
    if method == 0 and flags & 8:
        return None
    name_start = offset + _ZIP_LOCAL_HEADER.size
    data_start = name_start + name_len + extra_len
    if data_start > len(data) or (not flags & 8 and data_start + size > len(data)):
        return None
    raw = data[name_start : name_start + name_len]
    name = raw.decode("utf-8" if flags & 0x800 else "cp437", "replace")
    return name, flags, method, data_start, size


class _Inflate(io.RawIOBase):
    """Raw deflate data from ``data[start:stop]``, or to the stream's end when ``stop`` is None.

    ``wbits`` is zlib's: the default reads raw deflate, ``zlib.MAX_WBITS`` a zlib stream.
    """

    def __init__(
        self, data: bytes, start: int, stop: int | None, wbits: int = -zlib.MAX_WBITS
    ) -> None:
        self._data = data
        self._position = start
        self._stop = len(data) if stop is None else stop
        self._inflater = zlib.decompressobj(wbits)

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        size = size if size > 0 else 64 * 1024
        while not self._inflater.eof:
            source = self._inflater.unconsumed_tail
            if not source:
                source = self._data[self._position : min(self._stop, self._position + 64 * 1024)]
                self._position += len(source)
            out = self._inflater.decompress(source, size)
            if out:
                return out
            if not source and not self._inflater.eof:
                raise zlib.error("deflate data ends early")
        return b""

    def readinto(self, buffer: Any) -> int:
        chunk = self.read(len(buffer))
        buffer[: len(chunk)] = chunk
        return len(chunk)

    def tell_input(self) -> int:
        """The offset just past the deflate data read so far."""
        remaining = (
            self._inflater.unused_data if self._inflater.eof else self._inflater.unconsumed_tail
        )
        return self._position - len(remaining)


def _zip_preflight(data: bytes, budget: Budget | None = None) -> None:
    """Walk the selected directory before ``zipfile`` allocates its member objects."""
    end = len(data) - _ZIP_END_SIZE
    if end < 0:
        raise zipfile.BadZipFile("missing zip end record")
    if data[end : end + 4] != _ZIP_END or data[-2:] != b"\0\0":
        end = data.rfind(_ZIP_END, max(0, len(data) - 0xFFFF - _ZIP_END_SIZE))
    if end < 0 or end + _ZIP_END_SIZE > len(data):
        raise zipfile.BadZipFile("missing zip end record")
    size = int.from_bytes(data[end + 12 : end + 16], "little")
    directory_end = end
    locator = end - 20
    if locator >= 0 and data[locator : locator + 4] == b"PK\x06\x07":
        _, disk, offset, disks = struct.unpack_from("<4sIQI", data, locator)
        if disk or disks > 1:
            raise zipfile.BadZipFile("multi-disk zip64")
        record = locator - 56
        if record < 0 or data[record : record + 4] != b"PK\x06\x06":
            raise ContentLimit("zip64 directory layout unsupported")
        if offset > record or int.from_bytes(data[record + 4 : record + 12], "little") != 44:
            raise ContentLimit("zip64 directory layout unsupported")
        if offset != record and data[offset : offset + 4] == b"PK\x06\x06":
            raise ContentLimit("zip64 directory layout unsupported")
        size = int.from_bytes(data[record + 40 : record + 48], "little")
        directory_end = record
    position = directory_end - size
    if position < 0:
        raise zipfile.BadZipFile("bad zip directory offset")
    count = 0
    remaining = MAX_MEMBERS - (budget.members if budget is not None else 0)
    while position < directory_end:
        if budget is not None:
            budget.check()
        if position + 46 > directory_end or data[position : position + 4] != b"PK\x01\x02":
            raise zipfile.BadZipFile("bad zip directory record")
        lengths = struct.unpack_from("<HHH", data, position + 28)
        position += 46 + sum(lengths)
        if position > directory_end:
            raise zipfile.BadZipFile("truncated zip directory record")
        count += 1
        if count > remaining:
            raise ContentLimit("archive members exceed 1000")


def _open_zip(data: bytes, budget: Budget | None = None) -> zipfile.ZipFile | None:
    """``data`` as a zip archive, or None when it does not open as one."""
    try:
        _zip_preflight(data, budget)
        return zipfile.ZipFile(io.BytesIO(data))
    except ContentLimit:
        raise
    except Exception:
        return None


def _zip_spans(data: bytes, archive: zipfile.ZipFile) -> list[tuple[int, int]]:
    """The byte ranges of each member (local header through its data) and of the directory."""
    spans = [(archive.start_dir, len(data))]
    for info in archive.infolist():
        start = info.header_offset
        header = data[start : start + _ZIP_LOCAL_SIZE]
        extra = 0
        if len(header) == _ZIP_LOCAL_SIZE:
            extra = int.from_bytes(header[26:28], "little") + int.from_bytes(
                header[28:30], "little"
            )
        spans.append((start, start + _ZIP_LOCAL_SIZE + extra + info.compress_size))
    return spans


def _mime_headers(data: bytes) -> bytes | None:
    """The header block in the first 8 KiB of a mail message, in lower case, or None.

    None when ``data`` does not start like a message. A block with no blank line inside the
    8 KiB is read to their end.
    """
    head = data[:_MIME_PARTS_BYTES]
    if not _MIME_FIRST_LINE.match(head):
        return None
    blank = _MIME_BLANK.search(head)
    headers = (head[: blank.start()] if blank else head).lower()
    names = {match.group(1) for match in _MIME_HEADER_NAME.finditer(headers)}
    if b"content-type" not in names or not names & _MIME_MESSAGE_HEADERS:
        return None
    return headers


def _mime_names_parts(lowered: bytes) -> bool:
    return b"multipart/" in lowered or _MIME_ENCODED.search(lowered) is not None


def _mime_parts_are_members(data: bytes) -> bool:
    """True when the first 8 KiB of a message names a multipart body or an encoded part."""
    headers = _mime_headers(data)
    return headers is not None and _mime_names_parts(headers)


def _mime_header_block(data: bytes) -> bytes | None:
    """A mail message's whole header block, when it ends inside 64 KiB, or None.

    The block ends where the mail parser ends it, which needs no blank line: a line that is
    CR alone ends it, and so does a first body line that follows the last header directly.
    A block that runs past the window is not read: the mail library reads a long folded
    Content-Type in quadratic time, and a block that long is not ordinary mail.
    """
    head = data[:_MIME_HEADER_BYTES]
    if not _MIME_FIRST_LINE.match(head):
        return None
    block = _MIME_HEADER_BLOCK.match(head)
    if block is None or (block.end() == len(head) and len(data) > len(head)):
        return None
    written = head[: block.end()]
    names = {match.group(1) for match in _MIME_BLOCK_NAME.finditer(written.lower())}
    if b"content-type" not in names or not names & _MIME_MESSAGE_HEADERS:
        return None
    return written


def _mime_message(data: bytes) -> bool:
    """True for a mail message a mail reader shows as something other than its bytes.

    The first 8 KiB decides for a message that names its parts there. Past that the header
    block has to end inside 64 KiB, and the message either names its parts further down or
    has one body that is decoded. A single ``text/plain`` part in UTF-8 or ASCII with no
    transfer encoding reads the same in a mail reader and in a text editor, so that message
    stays one unit and is not a container.
    """
    if _mime_parts_are_members(data):
        return True
    block = _mime_header_block(data)
    return block is not None and (_mime_names_parts(block.lower()) or _mime_body_decoded(block))


def _mime_one_body(data: bytes) -> bool:
    """True for a message opened only because its one body is decoded before it is shown.

    Unopened, such a message is one unit of text. Its body is a second reading of that unit
    and not another file, which is what the callers act on: the body is not counted as an
    archive member, and the message is not opened where that would cost a level of depth.
    """
    if _mime_parts_are_members(data):
        return False
    block = _mime_header_block(data)
    return block is not None and not _mime_names_parts(block.lower()) and _mime_body_decoded(block)


# A unit is asked more than once (to open it, to count it, to choose its text views); the
# answer for the last few header blocks is kept so the headers are parsed once.
@functools.lru_cache(maxsize=8)
def _mime_body_decoded(headers: bytes) -> bool:
    """True when the one body under ``headers`` is decoded before a mail reader shows it.

    The block goes through the parser that reads the parts, so a folded line, a quoted
    parameter, or an RFC 2231 charset means here what it means there. The body is decoded when
    its transfer encoding is one the parser decodes, when it is HTML (a mail reader renders
    it, so a sentence split by inline tags is one sentence), and when it is text in a legacy
    charset.
    """
    part = email.message_from_bytes(headers, policy=email.policy.compat32)
    # The two answers that need no parameter come first: the mail library reads a parameter
    # in time quadratic in the header's length.
    if _mime_transfer_encoding(part) in _MIME_DECODED or _mime_media_type(part) == "text/html":
        return True
    try:
        codec = _mime_codec(_mime_charset(part))
    except (TypeError, ValueError):
        # Python 3.12.3 raises on some parameters other mail readers read past: a TypeError
        # on mixed RFC 2231 continuations, a ValueError on a NUL in the charset. The charset
        # is then unknown, so the message is opened. The part reader raises on the same
        # header, and the scan is incomplete as it is for that part in a multipart message,
        # where staying one unit would leave it clean with the body unread.
        return True
    return codec not in _MIME_UTF8_CODECS | _MIME_NOT_CHARSETS


def _mime_past_comments(value: str) -> int:
    """Where ``value`` starts after leading white space and RFC 5322 comments.

    A comment nests, and a backslash quotes the character after it. A comment that never
    closes runs to the end of the value, as it does in the mail library. Every step moves
    forward, so a value of any length is read once and needs no cap.
    """
    position = depth = 0
    while position < len(value):
        if depth:
            mark = _MIME_COMMENT_MARK.search(value, position)
            if mark is None:
                return len(value)
            position = mark.end()
            if mark.group() == "\\":
                position += 1
            else:
                depth += 1 if mark.group() == "(" else -1
        elif value[position] == "(":
            depth, position = 1, position + 1
        elif value[position] in " \t":
            position += 1
        else:
            break
    return min(position, len(value))


def _mime_transfer_encoding(part: email.message.Message) -> str:
    """The transfer encoding a current mail library decodes ``part`` with, in lower case.

    Python 3.13 under its default policy takes the first token of the value: past white space
    and comments, up to white space or a special character. So ``base64`` with a trailing
    space, a value folded onto the next line, ``quoted-printable (x)``, and ``base64; x=y``
    are each decoded. Its compat32 policy strips the value instead, and Python 3.12.3 compares
    it as written and decodes none of the four. Reading the value here keeps the result from
    depending on the interpreter that runs the scan.
    """
    written = str(part.get("content-transfer-encoding", ""))
    stripped = written.strip().lower()
    if stripped in _MIME_DECODED:
        return stripped
    value = written.replace("\r", "").replace("\n", "")
    token = _MIME_TOKEN.match(value, _mime_past_comments(value))
    return token.group().strip().lower() if token else ""


def _mime_media_type(part: email.message.Message) -> str:
    """The part's media type in lower case, read past comments and quotes.

    The mail library gives ``text/html (x)`` back whole and reads ``(x) text/html`` and
    ``"text/html"`` as text/plain, while other mail readers render all three as HTML. The
    library's own reading is kept when it is a type this module already names.
    """
    declared = part.get_content_type()
    if declared in _MIME_PART_SUFFIX:
        return declared
    value = str(part.get("content-type", "")).replace("\r", "").replace("\n", "")
    media = _MIME_MEDIA_TYPE.match(value, _mime_past_comments(value))
    return media.group(1).lower() if media else declared


def _mime_charset(part: email.message.Message) -> str | None:
    """A text part's declared charset in lower case, "" for none, and None for a part that is
    not text.

    The mail library reads a parameter in time quadratic in the header's length, so a part's
    charset is asked for once and handed on.
    """
    if part.get_content_maintype() != "text":
        return None
    return (part.get_content_charset() or "").lower()


def _mime_codec(charset: str | None) -> str:
    """The codec ``charset`` names, or "" for no charset and for one with no decoder.

    The codec's own name, so ANSI_X3.4-1968 (ASCII by its registered name, which cron writes
    on ordinary mail) and utf_8 are the codecs they mean.
    """
    try:
        return codecs.lookup(charset).name if charset else ""
    except LookupError:
        # The part's bytes are kept as written, so nothing would differ.
        return ""


# Containers recognized from their header that the scanner cannot open. Their members are
# compressed, encrypted, or stored by reference, so a clean verdict would describe only the
# outer bytes. Each prefix is the format's full fixed header, not a 2-byte guess, so ordinary
# binaries and text that name a format stay readable.
_UNSUPPORTED_PREFIXES = (
    b"7z\xbc\xaf\x27\x1c",  # 7-Zip
    b"Rar!\x1a\x07",  # RAR 1.5 to 5
    b"\x28\xb5\x2f\xfd",  # Zstandard frame
    b"\x04\x22\x4d\x18",  # LZ4 frame
    b"\x02\x21\x4c\x18",  # LZ4 legacy frame
    b"MSCF\x00\x00\x00\x00",  # Windows cabinet
    b"ITSF\x02\x00\x00\x00",  # Compiled HTML Help 2
    b"ITSF\x03\x00\x00\x00",  # Compiled HTML Help 3
    b"MSWIM\x00\x00\x00",  # Windows imaging
    b"xar!\x00\x1c",  # xar, as in macOS .pkg installers
    b"!<thin>\n",  # thin ar: its members are other files
)
# A Zstandard skippable frame, an odc cpio header, an ACE header, an LHA level 0-2 header,
# and a Unix compress (.Z) header: its reserved bits clear and 9 to 16 bits a code.
_UNSUPPORTED_PATTERN = re.compile(
    rb"[\x50-\x5f]\x2a\x4d\x18|070707[0-7]{70}|.{7}\*\*ACE\*\*|..-lh[0-7d]-"
    rb"|\x1f\x9d[\x09-\x10\x89-\x90]",
    re.DOTALL,
)


def unsupported_container(data: bytes) -> bool:
    """True for a container format the scanner recognizes but cannot open."""
    return data.startswith(_UNSUPPORTED_PREFIXES) or _UNSUPPORTED_PATTERN.match(data) is not None


def content_units(
    unit: ContentUnit, budget: Budget, depth: int = 0, *, inside_body: bool = False
) -> Iterator[ContentUnit]:
    budget.check()
    if unsupported_container(unit.data):
        raise ContentLimit("unsupported archive")
    kind = archive_kind(unit.data, budget)
    one_body = kind == "mime" and _mime_one_body(unit.data)
    # A message opened for its one body is text, read as one unit when it is not opened. It
    # stays that unit where opening it would cost more than a second reading: at the depth
    # limit, where an archive of ordinary HTML mail would turn incomplete, and as the body of
    # another such message, where each level would decode the same bytes again.
    if one_body and (inside_body or depth >= MAX_ARCHIVE_DEPTH):
        kind = None
    if kind is None:
        _cover_unopened(unit, budget)
        yield unit
        return
    if depth >= MAX_ARCHIVE_DEPTH:
        raise ContentLimit("archive depth exceeds 3")
    reader = CoverageReader.mail if kind == "mime" else CoverageReader.archive
    try:
        members = (
            _zip_members(unit, budget)
            if kind == "zip"
            else ((*member, frozenset[Package]()) for member in _members(unit, kind, budget))
        )
        for index, name, data, package in members:
            path = (*unit.member_path, f"{kind}:{index}")
            member = ContentUnit(name, data, path, one_body, package)
            yield from content_units(member, budget, depth + 1, inside_body=one_body)
        budget.cover(reader, CoverageState.inspected, unit.member_path)
    except (
        OSError,
        EOFError,
        RuntimeError,
        ValueError,
        zipfile.BadZipFile,
        tarfile.TarError,
        email.errors.MessageError,
        lzma.LZMAError,
    ):
        budget.cover(reader, CoverageState.parse_failed, unit.member_path)
        raise ContentLimit("archive unreadable or encrypted") from None
    yield unit


def _cover_unopened(unit: ContentUnit, budget: Budget) -> None:
    """Record a unit that looks like a zip or a mail message and was not opened as one.

    A zip end record in the last 64 KiB that no zip reader opens leaves the bytes one unit;
    so does a mail header block that names ``Content-Type`` and runs past the 64 KiB the
    mail reader reads. Both are scanned as written, so each is a coverage gap, not a hold.
    """
    data = unit.data
    if _ZIP_END in data[-(0xFFFF + _ZIP_END_SIZE) :]:
        opened = _open_zip(data, budget)
        if opened is None:
            budget.cover(CoverageReader.archive, CoverageState.parse_failed, unit.member_path)
        else:
            opened.close()
    head = data[:_MIME_HEADER_BYTES]
    if len(data) > len(head) and _MIME_FIRST_LINE.match(head):
        block = _MIME_HEADER_BLOCK.match(head)
        if block is not None and block.end() == len(head) and b"content-type:" in head.lower():
            budget.cover(CoverageReader.mail, CoverageState.budget, unit.member_path)


# The part each packaging convention lists. LibreOffice opens a package only under the exact
# name; the comparison ignores case for a reader that does not.
_PACKAGE_PARTS = {"[content_types].xml": Package.OPC, "meta-inf/manifest.xml": Package.ODF}


def _zip_members(
    unit: ContentUnit, budget: Budget
) -> Iterator[tuple[int, str, bytes, frozenset[Package]]]:
    """A zip's members, each with the packaging conventions its archive follows."""
    base = 0
    covered: list[tuple[int, int]] = []
    package = frozenset[Package]()
    for opened in _zip_archives(unit.data, budget):
        covered.extend(_zip_spans(unit.data, opened))
        entries = opened.infolist()
        if len(entries) + budget.members > MAX_MEMBERS:
            raise ContentLimit("archive members exceed 1000")
        listed = frozenset(
            kind for info in entries if (kind := _PACKAGE_PARTS.get(info.filename.lower()))
        )
        package = package | listed
        for index, info in enumerate(entries, base):
            budget.member()
            # orig_filename keeps the NUL and backslashes that ZipInfo.filename rewrites.
            _check_member_name(info.orig_filename)
            if stat.S_IFMT(info.external_attr >> 16) not in _ZIP_PLAIN_MODES:
                raise ContentLimit("archive contains unsupported member")
            if info.file_size > MAX_FILE_BYTES:
                raise ContentLimit("archive member exceeds 100MB")
            if info.flag_bits & 1:
                raise ContentLimit("archive unreadable or encrypted")
            if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
                raise zipfile.BadZipFile("stored member size mismatch")
            # ZipExtFile trims output to file_size before checking the CRC. Give it room
            # for one more byte so a valid checksum of just the prefix cannot pass.
            checked = copy.copy(info)
            checked.file_size += 1
            with opened.open(checked) as stream:
                data = budget.read(stream)
            if len(data) != info.file_size or (info.is_dir() and data):
                raise zipfile.BadZipFile("member size mismatch")
            if info.is_dir():
                continue
            if Package.ODF in listed and _PACKAGE_PARTS.get(info.filename.lower()) is Package.ODF:
                _cover_manifest(data, budget, unit.member_path)
            yield index, info.filename, data, listed
        base += len(entries)
    for index, name, data in _unlisted_zip_entries(
        unit.data, covered, base, budget, unit.member_path
    ):
        yield index, name, data, package


# An element named encryption-data, under any prefix, after ``plain_xml``.
_ENCRYPTION_DATA = re.compile(rb"<(?:[A-Za-z_][\w.-]*:)?encryption-data[\s/>]")


def _cover_manifest(data: bytes, budget: Budget, key: tuple[str, ...]) -> None:
    """Record an OpenDocument package by its manifest.

    A member the manifest gives ``encryption-data`` is stored encrypted (ODF 1.2 part 3,
    section 4.8): LibreOffice needs the password to read it, and the readers here see
    ciphertext, so the package is ``unsupported``. That is the whole document when its
    content is encrypted, or one part, such as a password-protected Basic library, when the
    rest is not. A comment or CDATA that names the element is not one, as an XML parser
    reads it.
    """
    encrypted = _ENCRYPTION_DATA.search(plain_xml(utf8_xml(data), budget, expand=False))
    state = CoverageState.inspected if encrypted is None else CoverageState.unsupported
    budget.cover(CoverageReader.opendocument, state, key)


def _members(unit: ContentUnit, kind: str, budget: Budget) -> Iterator[tuple[int, str, bytes]]:
    if kind == "mime":
        yield from _mime_members(unit, budget)
    elif kind == "tar":
        # Stream mode avoids collecting all member metadata before enforcing the count cap.
        with tarfile.open(fileobj=io.BytesIO(unit.data), mode="r|") as archive:
            count = 0
            for count, entry in enumerate(archive, 1):
                budget.member()
                _check_member_name(entry.name)
                if entry.isdir():
                    continue
                if not entry.isfile():
                    raise ContentLimit("archive contains unsupported member")
                if entry.size > MAX_FILE_BYTES:
                    raise ContentLimit("archive member exceeds 100MB")
                extracted = archive.extractfile(entry)
                if extracted is None:
                    raise ContentLimit("archive member unreadable")
                with extracted:
                    yield count - 1, entry.name, budget.read(extracted)
            # After the first entry tarfile stops on a bad header as well as on
            # a zero block. Its offset still points at the next expected header.
            end = archive.offset
            if any(unit.data[end : end + tarfile.BLOCKSIZE]):
                raise tarfile.ReadError("invalid next tar header")
            tail = re.compile(rb"[^\0]").search(unit.data, end)
            if tail:
                budget.member()
                with io.BytesIO(unit.data) as remainder:
                    remainder.seek(tail.start())
                    yield count, "tar-tail", budget.read(remainder)
    elif kind == "ar":
        yield from _ar_members(unit, budget)
    elif kind == "cpio":
        yield from _cpio_members(unit, budget)
    else:
        # A .tar.gz names the decoded member by its stem.
        budget.member()
        name = Path(unit.name).stem
        if unit.name.lower().endswith((".tgz", ".txz", ".tbz", ".tbz2", ".tlz")):
            name += ".tar"
        if kind == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(unit.data)) as compressed:
                yield 0, name, budget.read(compressed)
            return
        reader = (
            _Inflate(unit.data, 0, None, zlib.MAX_WBITS)
            if kind == "zlib"
            else _Frames(unit.data, kind, budget)
        )
        with io.BufferedReader(reader) as stream:
            yield 0, name, budget.read(stream)
        end = _past_padding(unit.data, reader.tell_input())
        if end < len(unit.data):
            budget.member()
            yield 1, f"{kind}-tail", budget.read(io.BytesIO(unit.data[end:]))


def _past_padding(data: bytes, position: int) -> int:
    padding = _ZERO_PADDING.match(data, position)
    return padding.end() if padding else position


class _Frames(io.RawIOBase):
    """Read adjacent frames together and keep the precise end of the last one.

    BZ2File and LZMAFile read ahead and can discard a suffix. Use the decoders'
    unused_data to put the cursor back at the boundary after each frame.
    """

    def __init__(self, data: bytes, kind: str, budget: Budget) -> None:
        self._data = data
        self._kind = kind
        self._budget = budget
        self._position = 0
        self._decoder: bz2.BZ2Decompressor | lzma.LZMADecompressor | None = None
        self._start = self._crc = self._size = 0

    def readable(self) -> bool:
        return True

    def tell_input(self) -> int:
        return self._position

    def readinto(self, buffer: Any) -> int:
        if not buffer:
            return 0
        while True:
            self._budget.check()
            if self._decoder is None:
                self._decoder = self._next_frame()
                if self._decoder is None:
                    return 0
            decoder = self._decoder
            chunk = b""
            if decoder.needs_input:
                chunk = self._data[self._position : self._position + 64 * 1024]
                if not chunk:
                    raise EOFError("compressed member ends early")
                self._position += len(chunk)
            out = decoder.decompress(chunk, len(buffer))
            if self._kind == "lzip":
                self._crc = zlib.crc32(out, self._crc)
                self._size += len(out)
            if decoder.eof:
                self._position -= len(decoder.unused_data)
                if self._kind == "lzip":
                    self._finish_lzip()
                self._decoder = None
            if out:
                buffer[: len(out)] = out
                return len(out)

    def _next_frame(self) -> bz2.BZ2Decompressor | lzma.LZMADecompressor | None:
        data, pos = self._data, self._position
        if self._kind == "bzip2":
            return bz2.BZ2Decompressor() if _BZIP2.match(data, pos) else None
        if self._kind == "xz":
            # XZ permits groups of four padding zeros between streams.
            end = _past_padding(data, pos)
            if (end - pos) % 4 == 0 and data.startswith(b"\xfd7zXZ\x00", end):
                self._position = end
                return lzma.LZMADecompressor(lzma.FORMAT_XZ)
        if self._kind in ("xz", "lzma"):
            if _lzma_alone(data[pos : pos + 14]):
                return lzma.LZMADecompressor(lzma.FORMAT_ALONE)
            return None
        if not data.startswith(b"LZIP", pos):
            return None
        if _LZIP.match(data, pos) is None:
            raise ValueError("lzip header malformed")
        coded = data[pos + 5]
        dictionary = 1 << (coded & 0x1F)
        dictionary -= dictionary // 16 * (coded >> 5)
        lzma1 = {"id": lzma.FILTER_LZMA1, "dict_size": dictionary, "lc": 3, "lp": 0, "pb": 2}
        self._start = pos
        self._position += 6
        self._crc = self._size = 0
        return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma1])

    def _finish_lzip(self) -> None:
        if self._position + 20 > len(self._data):
            raise EOFError("lzip trailer missing")
        crc, size, stored = struct.unpack_from("<IQQ", self._data, self._position)
        self._position += 20
        if crc != self._crc or size != self._size or stored != self._position - self._start:
            raise ValueError("lzip member does not match its trailer")


def _ar_members(unit: ContentUnit, budget: Budget) -> Iterator[tuple[int, str, bytes]]:
    """Members of a System V or BSD ar archive (a .deb's outer layer, a static library).

    Members are stored, not compressed. The symbol table and GNU long-name table are read as
    metadata; a malformed header or a size past the end is an unreadable archive.
    """
    data = unit.data
    position = len(_AR_MAGIC)
    names = b""
    index = 0
    while position < len(data):
        budget.check()
        header = data[position : position + 60]
        if len(header) < 60 or header[58:60] != b"`\n":
            raise ValueError("ar header")
        size = int(header[48:58].strip() or b"0")
        start = position + 60
        end = start + size
        if size < 0 or end > len(data):
            raise ValueError("ar member size")
        position = end + (end & 1)
        raw = header[:16].rstrip(b" ")
        body = data[start:end]
        if raw == b"//":
            names = body
            continue
        if raw in (b"/", b"/SYM64/"):
            continue
        if raw.startswith(b"#1/"):
            length = int(raw[3:])
            if not 0 <= length <= len(body):
                raise ValueError("ar member name")
            raw, body = body[:length].rstrip(b"\0"), body[length:]
        elif raw.startswith(b"/") and raw[1:].isdigit():
            raw = names[int(raw[1:]) :].split(b"\n", 1)[0].removesuffix(b"/")
        else:
            raw = raw.removesuffix(b"/")
        budget.member()
        name = raw.decode("utf-8", errors="replace")
        _check_member_name(name)
        if size > MAX_FILE_BYTES:
            raise ContentLimit("archive member exceeds 100MB")
        yield index, name, budget.read(io.BytesIO(body))
        index += 1


def _cpio_members(unit: ContentUnit, budget: Budget) -> Iterator[tuple[int, str, bytes]]:
    """Regular-file members of a newc or crc cpio archive (an initramfs, an RPM payload).

    Directories are skipped; a symlink, device, or other special member is unsupported, as in
    tar. Hard links store their data once, on the last link, so earlier links are empty. The
    walk goes on past each trailer, as the kernel reads a concatenated initramfs.
    """
    data = unit.data
    position = 0
    index = 0
    while True:
        budget.check()
        header = data[position : position + 110]
        if _CPIO_NEWC.fullmatch(header) is None:
            raise ValueError("cpio header")
        fields = [int(header[6 + 8 * slot : 14 + 8 * slot], 16) for slot in range(13)]
        mode, size, name_size = fields[1], fields[6], fields[11]
        name_start = position + 110
        start = (name_start + name_size + 3) & ~3
        end = start + size
        if name_size < 1 or end > len(data):
            raise ValueError("cpio member size")
        raw = data[name_start : name_start + name_size].rstrip(b"\0")
        position = (end + 3) & ~3
        if raw == b"TRAILER!!!":
            # An initramfs concatenates archives: early microcode, then a compressed main
            # archive, or two archives after one xz stream decodes. Padding zeros are skipped;
            # another header continues the walk, and any other tail is a member of its own.
            position = _past_padding(data, position)
            if position >= len(data):
                return
            if _CPIO_NEWC.match(data, position) is not None:
                continue
            budget.member()
            yield index, "cpio-tail", budget.read(io.BytesIO(data[position:]))
            return
        budget.member()
        name = raw.decode("utf-8", errors="replace")
        _check_member_name(name)
        kind = stat.S_IFMT(mode)
        if kind == stat.S_IFDIR:
            index += 1
            continue
        if kind != stat.S_IFREG:
            raise ContentLimit("archive contains unsupported member")
        if size > MAX_FILE_BYTES:
            raise ContentLimit("archive member exceeds 100MB")
        yield index, name, budget.read(io.BytesIO(data[start:end]))
        index += 1


def _check_member_name(name: str) -> None:
    """Refuse a member name that another unpacker would write outside its target directory.

    Nothing here extracts to disk, but a clean verdict would tell a consumer that unpacks the
    archive later that it is safe. ``./a`` and ``notes..txt`` stay in the tree. The reason never
    carries the name, because reports identify members by ordinal only.
    """
    path = name.replace("\\", "/")
    if (
        "\x00" in path
        or path.startswith("/")
        or _DRIVE.match(path) is not None
        or ".." in path.split("/")
    ):
        raise ContentLimit("archive member escapes the archive")


def _mime_members(unit: ContentUnit, budget: Budget) -> Iterator[tuple[int, str, bytes]]:
    """Decode each leaf part of a mail message: bodies, attachments, and nested messages' leaves.

    The ordinal is the part's position in the message walk, so a report never carries a part
    name. The member name is the attachment's final path component, or a suffix from the part
    type, so the name checks and the ``yara_gate_ext`` global see what a reader would save. Mail
    has no directory tree, so a filename such as ``../x`` is reduced to ``x`` rather than refused.
    """
    budget.check()
    nodes = 0

    def new_part(
        policy: "email.policy.Policy[email.message.Message]",
    ) -> email.message.Message:
        nonlocal nodes
        budget.check()
        if nodes >= MAX_MIME_NODES:
            raise ContentLimit("mail structure exceeds 2001 parts")
        nodes += 1
        return email.message.Message(policy=policy)

    parser = email.parser.BytesFeedParser(
        policy=email.policy.compat32.clone(message_factory=new_part)
    )
    for start in range(0, len(unit.data), 64 * 1024):
        budget.check()
        parser.feed(unit.data[start : start + 64 * 1024])
    message = parser.close()
    # The body of a message opened for that body is the unit read again, not another file. It
    # is not counted as a member, so an archive of 600 HTML messages is 600 members and not
    # 1,200; its bytes count against the size limits like any part's.
    one_body = _mime_one_body(unit.data)
    newly_opened = not _mime_parts_are_members(unit.data)
    for index, part in enumerate(message.walk()):
        if part.is_multipart():
            continue
        if one_body:
            budget.check()
        else:
            budget.member()
        payloads = _mime_part_payloads(part)
        if not payloads:
            continue
        # The body of a message opened for it takes its suffix from the media type read past
        # comments and quotes, which is why it was opened. Any other part keeps the name the
        # mail library's reading of its type gives it.
        name = _mime_part_name(part, index, _mime_media_type(part) if one_body else None)
        charset = _mime_charset(part)
        if charset and not _mime_codec(charset):
            # A charset with no codec: the part is scanned as written, not as a reader shows it.
            budget.cover(CoverageReader.mail, CoverageState.unsupported, unit.member_path)
        for payload in payloads:
            if len(payload) > MAX_FILE_BYTES:
                raise ContentLimit("archive member exceeds 100MB")
            budget.expanded += len(payload)
            if budget.expanded > MAX_EXTRACT_BYTES:
                raise ContentLimit("extracted size exceeds 500MB")
            if newly_opened:
                text = _mime_newly_read(charset, payload, one_body)
                if text is None:
                    # A UTF-16 or UTF-32 part that does not decode is left to the raw message.
                    budget.cover(CoverageReader.mail, CoverageState.parse_failed, unit.member_path)
                else:
                    yield index, name, text
            else:
                yield index, name, _mime_part_text(charset, payload)


def _mime_newly_read(charset: str | None, payload: bytes, one_body: bool) -> bytes | None:
    """The text of a part of a message opened for its long header block or for its one body,
    or None to leave the part to the raw message.

    A message whose first 8 KiB names its parts keeps the reading ``_mime_part_text`` gives.
    Ordinary mail of the kinds read here is clean as one unit of text, and each case below
    keeps it clean.
    """
    codec = _mime_codec(charset)
    if codec.startswith(_MIME_WIDE_CODECS):
        # Kept in its encoding, a UTF-16 or UTF-32 part is an incomplete scan when it does
        # not decode (Python's mail generator writes such bodies) and a file type mismatch
        # when it has no byte order mark. Here the part is the text it decodes to, and one
        # that does not decode is not a unit.
        try:
            return payload.decode(codec).encode("utf-8")
        except UnicodeError:
            return None
    if one_body and codec in _MIME_NOT_CHARSETS:
        return payload
    if codec in _MARK_CODECS:
        try:
            return payload.decode(codec).translate(_MARKS).encode("utf-8")
        except UnicodeError:
            return payload
    return _mime_part_text(charset, payload)


def _mime_part_payloads(part: email.message.Message) -> list[bytes]:
    """A part's body in each reading a mail library gives it, the decoded one first.

    One reading when the transfer encoding is written as its bare name, or is not one the
    library decodes. A value that names an encoding with anything around it (a trailing space,
    a fold, a comment, a parameter) is decoded by Python 3.13 and left as written by 3.12.3,
    and other mail readers side with either, so both bodies are members under the part's one
    ordinal. The header is rewritten before the library is asked, so the interpreter that
    runs the scan does not choose between them.
    """
    header = part.get("content-transfer-encoding")
    encoding = _mime_transfer_encoding(part)
    if header is None or encoding not in _MIME_DECODED or str(header).lower() == encoding:
        readings = [part.get_payload(decode=True)]
    else:
        del part["content-transfer-encoding"]
        written = part.get_payload(decode=True)
        part["Content-Transfer-Encoding"] = encoding
        readings = [part.get_payload(decode=True), written]
    payloads: list[bytes] = []
    for payload in readings:
        if isinstance(payload, bytes) and payload and payload not in payloads:
            payloads.append(payload)
    return payloads


def _mime_part_name(part: email.message.Message, index: int, media: str | None = None) -> str:
    filename = part.get_filename()
    if filename:
        name = Path(filename.replace("\\", "/")).name
        if name:
            return name
    return f"part-{index}{_MIME_PART_SUFFIX.get(media or part.get_content_type(), '')}"


def _mime_part_text(charset: str | None, payload: bytes) -> bytes:
    """Transcode a text part declared in a legacy charset to UTF-8 so the lexical rules read it.

    ``charset`` is what ``_mime_charset`` gives for the part.
    """
    if charset is None or charset in _MIME_KEPT_CHARSETS:
        return payload
    try:
        # A part is read through whichever codec its charset names, so one too large to
        # decode in bounded time is unread, and not text as written. Punycode is the only
        # codec measured that is slower than linear.
        if codecs.lookup(charset).name == "punycode" and len(payload) > _MIME_PUNYCODE_BYTES:
            raise ContentLimit("archive unreadable or encrypted")
        return payload.decode(charset).encode("utf-8")
    except (LookupError, UnicodeError):
        return payload


_JSON_START = re.compile(r"[\[{]\s*(?:[\"{\[\]}\d-]|(?:true|false|null)\b)")
# How far into a text a JSON value may start, after a mark, white space, and comments.
_JSON_HEAD = 8192


# A base64 token long enough to hold a sentence (12 bytes), standard or URL-safe, optionally
# wrapped at line ends the way mail and PEM-style tools wrap it. Possessive, so ordinary words
# fail fast and a long run is read once.
_B64_TOKEN = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}+(?:\r?\n[A-Za-z0-9+/_-]{4,}+)*+=*+"
)
_B64_WRAP = re.compile(r"\r?\n")
# Readable decoded runs, each scanned on its own; more is incomplete, never dropped.
MAX_B64_TEXTS = 1024
_ENCODED_WORD = re.compile(r"=\?[^?\s]{1,40}\?[BbQq]\?[^?\s]*\?=")
_B64_PROBE = 256
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_PERCENT_MIN = 3
# A query string that encodes spaces as + needs no %XX escape at all. The literal + leads, so
# the search skips ahead to each + instead of trying every position.
_PLUS_RUN = re.compile(r"\+[A-Za-z]{1,64}\+[A-Za-z]{1,64}\+")
# The characters a base64 token is made of, less = (a query writes q=word+word).
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def base64_texts(text: str, budget: Budget) -> list[str]:
    """Base64 runs in ``text`` that decode to readable text, each as its own string.

    A reader or model decodes an encoded instruction as easily as it reads a plain one, so each
    run that decodes to UTF-8, or to UTF-16LE (PowerShell's -EncodedCommand form), and reads as
    text with at least one space is kept. Images, keys, hashes, and identifiers decode to
    binary and are dropped after a short probe. The caller scans each run apart, so two runs
    cannot form one phrase. Every candidate is read, under the scan deadline; more than
    ``MAX_B64_TEXTS`` readable runs is incomplete. A wrapped run that does not decode whole is
    tried line by line, because a following line of ordinary text can join the token.

    "/" is a base64 character and also joins the segments of a URL path, so a segment that is
    base64 reads as one token with the path before it (``invalid/e/c/SWdub3Jl...``) and decodes
    to nothing. A token, or a line of one, that does not decode whole is therefore tried
    segment by segment as well.
    """
    pieces: list[str] = []
    for count, match in enumerate(_B64_TOKEN.finditer(text)):
        if count % 256 == 255:
            budget.check()
        token = match.group()
        decoded = _b64_token_text(_B64_WRAP.sub("", token))
        found = [decoded] if decoded is not None else []
        if decoded is None:
            wrapped = "\n" in token
            for line in token.splitlines():
                if wrapped and len(line) >= 16 and (each := _b64_token_text(line)) is not None:
                    found.append(each)
                elif "/" in line:
                    found.extend(_b64_segment_texts(line, budget))
        for piece in found:
            pieces.append(piece)
            if len(pieces) > MAX_B64_TEXTS:
                raise ContentLimit("base64 text runs exceed 1024")
    return pieces


def _b64_segment_texts(line: str, budget: Budget) -> list[str]:
    """The "/"-separated parts of ``line`` that decode to readable text on their own."""
    found: list[str] = []
    for count, part in enumerate(line.split("/")):
        if count % 1024 == 1023:
            budget.check()
        if len(part) >= 16 and (each := _b64_token_text(part)) is not None:
            found.append(each)
            if len(found) > MAX_B64_TEXTS:
                break
    return found


def _b64_token_text(run: str) -> str | None:
    urlsafe = "-" in run or "_" in run
    if urlsafe and ("+" in run or "/" in run):
        return None  # Neither alphabet: a path, a slug, or an identifier.
    return _b64_readable(run, b"-_" if urlsafe else None)


def mime_header_text(data: bytes) -> str | None:
    """A MIME message's headers with RFC 2047 encoded words decoded, when it has any."""
    head = data[:_MIME_HEADER_BYTES]
    blank = _MIME_BLANK.search(head)
    raw = (head[: blank.start()] if blank else head).decode("latin-1")
    unfolded = re.sub(r"\r?\n[ \t]+", " ", raw)
    if _ENCODED_WORD.search(unfolded) is None:
        return None
    lines = []
    for line in unfolded.splitlines():
        try:
            lines.append(str(email.header.make_header(email.header.decode_header(line))))
        except (LookupError, ValueError, UnicodeError, email.errors.HeaderParseError):
            lines.append(line)
    decoded = "\n".join(lines)
    return decoded if decoded != unfolded else None


def _b64_readable(run: str, altchars: bytes | None) -> str | None:
    run = run.rstrip("=")
    run = run[: len(run) - len(run) % 4] if len(run) % 4 == 1 else run
    padded = run + "=" * (-len(run) % 4)
    try:
        head = base64.b64decode(padded[:_B64_PROBE], altchars=altchars, validate=True)
    except (ValueError, binascii.Error):
        return None
    if _b64_decode_text(head, probe=True) is None:
        return None
    try:
        raw = base64.b64decode(padded, altchars=altchars, validate=True)
    except (ValueError, binascii.Error):
        return None
    return _b64_decode_text(raw, probe=False)


def _b64_decode_text(raw: bytes, *, probe: bool) -> str | None:
    """Decoded text when ``raw`` reads as text; a probe tolerates a sequence cut at its end."""
    if len(raw) >= 4 and raw[1::2].count(0) * 10 >= (len(raw) // 2) * 9:
        encoding = "utf-16-le"
        raw = raw[: len(raw) - len(raw) % 2]
    else:
        encoding = "utf-8"
    try:
        decoded = raw.decode(encoding)
    except UnicodeDecodeError as exc:
        if not probe or exc.start < len(raw) - 3:
            return None
        decoded = raw[: exc.start].decode(encoding)
    if not decoded:
        return None
    readable = sum(1 for char in decoded if char.isprintable() or char in "\t\r\n")
    if readable * 20 < len(decoded) * 19:
        return None
    if not probe and not any(char.isspace() for char in decoded):
        # One encoded word is an identifier or token, not an instruction.
        return None
    return decoded


def percent_text(text: str) -> str | None:
    """``text`` with %XX escapes and + spaces decoded, when it holds three escapes or a +-joined
    run of four words; otherwise None."""
    head = text[: 1 << 20]
    if len(_PERCENT.findall(head)) < _PERCENT_MIN and not _plus_words(head):
        return None
    decoded = urllib.parse.unquote_plus(text, errors="replace")
    return decoded if decoded != text else None


def _plus_words(text: str) -> bool:
    """True when a whole token is four or more letter words joined by +, as a query writes
    spaces; a base64 run that happens to hold +abc+def+ also holds digits or a slash."""
    for count, match in enumerate(_PLUS_RUN.finditer(text)):
        if count >= 64:
            return False
        start, end = match.start(), match.end()
        # A query token is short; walking further would read a whole base64 run char by char.
        low, high = max(0, start - 512), min(len(text), end + 512)
        while start > low and text[start - 1] in _B64_CHARS:
            start -= 1
        while end < high and text[end] in _B64_CHARS:
            end += 1
        if (start == low and low > 0) or (end == high and high < len(text)):
            continue
        words = text[start:end].split("+")
        if len(words) >= 4 and all(word.isascii() and word.isalpha() for word in words):
            return True
    return False


def _json_shaped(text: str) -> bool:
    """True when text opens like JSON, so an INI header such as [Section] is not decoded.

    A byte order mark, white space, and ``//`` or ``/* */`` comments may stand before the value,
    as in the JSON with comments that VS Code and dev containers read (jsonc-parser) and that
    ``json.loads`` reads after a mark. They are skipped within the first 8,192 characters, one
    comment at a time with str.find, as ``_opens_as_html`` skips HTML comments.
    """
    head = text[:_JSON_HEAD]
    position = 1 if head.startswith("\ufeff") else 0
    while True:
        while position < len(head) and head[position].isspace():
            position += 1
        if head.startswith("//", position):
            close = head.find("\n", position + 2)
            if close < 0:
                return False
            position = close + 1
        elif head.startswith("/*", position):
            close = head.find("*/", position + 2)
            if close < 0:
                return False
            position = close + 2
        else:
            return _JSON_START.match(head, position) is not None


# The labels a browser reads a declared charset by, from the WHATWG Encoding Standard's
# encodings.json, under the Python codec that decodes that encoding. The standard decodes GBK
# as gb18030, Big5 as Big5-HKSCS, Shift_JIS as Windows-31J (cp932), EUC-KR as windows-949
# (cp949), and ISO-8859-1 and ASCII as windows-1252, so those labels name the supersets; its
# ISO-2022-JP reads half-width katakana, which Python's iso2022_jp_ext does. "" is the
# replacement encoding, which shows no text. UTF-7 is not a label, and Chromium ignores it.
_WEB_ENCODINGS: dict[str, str] = {
    "utf-8": "unicode-1-1-utf-8 unicode11utf8 unicode20utf8 utf-8 utf8 x-unicode20utf8",
    "cp866": "866 cp866 csibm866 ibm866",
    "iso8859-2": (
        "csisolatin2 iso-8859-2 iso-ir-101 iso8859-2 iso88592 iso_8859-2 iso_8859-2:1987 l2 latin2"
    ),
    "iso8859-3": (
        "csisolatin3 iso-8859-3 iso-ir-109 iso8859-3 iso88593 iso_8859-3 iso_8859-3:1988 l3 latin3"
    ),
    "iso8859-4": (
        "csisolatin4 iso-8859-4 iso-ir-110 iso8859-4 iso88594 iso_8859-4 iso_8859-4:1988 l4 latin4"
    ),
    "iso8859-5": (
        "csisolatincyrillic cyrillic iso-8859-5 iso-ir-144 iso8859-5 iso88595 iso_8859-5 "
        "iso_8859-5:1988"
    ),
    "iso8859-6": (
        "arabic asmo-708 csiso88596e csiso88596i csisolatinarabic ecma-114 iso-8859-6 iso-8859-6-e "
        "iso-8859-6-i iso-ir-127 iso8859-6 iso88596 iso_8859-6 iso_8859-6:1987"
    ),
    "iso8859-7": (
        "csisolatingreek ecma-118 elot_928 greek greek8 iso-8859-7 iso-ir-126 iso8859-7 iso88597 "
        "iso_8859-7 iso_8859-7:1987 sun_eu_greek"
    ),
    "iso8859-8": (
        "csiso88598e csisolatinhebrew hebrew iso-8859-8 iso-8859-8-e iso-ir-138 iso8859-8 iso88598 "
        "iso_8859-8 iso_8859-8:1988 visual csiso88598i iso-8859-8-i logical"
    ),
    "iso8859-10": "csisolatin6 iso-8859-10 iso-ir-157 iso8859-10 iso885910 l6 latin6",
    "iso8859-13": "iso-8859-13 iso8859-13 iso885913",
    "iso8859-14": "iso-8859-14 iso8859-14 iso885914",
    "iso8859-15": "csisolatin9 iso-8859-15 iso8859-15 iso885915 iso_8859-15 l9",
    "iso8859-16": "iso-8859-16",
    "koi8-r": "cskoi8r koi koi8 koi8-r koi8_r",
    "koi8-u": "koi8-ru koi8-u",
    "mac-roman": "csmacintosh mac macintosh x-mac-roman",
    "cp874": "dos-874 iso-8859-11 iso8859-11 iso885911 tis-620 windows-874",
    "cp1250": "cp1250 windows-1250 x-cp1250",
    "cp1251": "cp1251 windows-1251 x-cp1251",
    "cp1252": (
        "ansi_x3.4-1968 ascii cp1252 cp819 csisolatin1 ibm819 iso-8859-1 iso-ir-100 iso8859-1 "
        "iso88591 iso_8859-1 iso_8859-1:1987 l1 latin1 us-ascii windows-1252 x-cp1252"
    ),
    "cp1253": "cp1253 windows-1253 x-cp1253",
    "cp1254": (
        "cp1254 csisolatin5 iso-8859-9 iso-ir-148 iso8859-9 iso88599 iso_8859-9 iso_8859-9:1989 l5 "
        "latin5 windows-1254 x-cp1254"
    ),
    "cp1255": "cp1255 windows-1255 x-cp1255",
    "cp1256": "cp1256 windows-1256 x-cp1256",
    "cp1257": "cp1257 windows-1257 x-cp1257",
    "cp1258": "cp1258 windows-1258 x-cp1258",
    "mac-cyrillic": "x-mac-cyrillic x-mac-ukrainian",
    "gb18030": (
        "chinese csgb2312 csiso58gb231280 gb2312 gb_2312 gb_2312-80 gbk iso-ir-58 x-gbk gb18030"
    ),
    "big5hkscs": "big5 big5-hkscs cn-big5 csbig5 x-x-big5",
    "euc_jp": "cseucpkdfmtjapanese euc-jp x-euc-jp",
    "iso2022_jp_ext": "csiso2022jp iso-2022-jp",
    "cp932": "csshiftjis ms932 ms_kanji shift-jis shift_jis sjis windows-31j x-sjis",
    "cp949": (
        "cseuckr csksc56011987 euc-kr iso-ir-149 korean ks_c_5601-1987 ks_c_5601-1989 ksc5601 "
        "ksc_5601 windows-949"
    ),
    "": "csiso2022kr hz-gb-2312 iso-2022-cn iso-2022-cn-ext iso-2022-kr replacement",
    "utf-16be": "unicodefffe utf-16be",
    "utf-16le": "csunicode iso-10646-ucs-2 ucs-2 unicode unicodefeff utf-16 utf-16le",
    "x-user-defined": "x-user-defined",
}
_WEB_CODECS = {label: codec for codec, labels in _WEB_ENCODINGS.items() for label in labels.split()}
# Names a browser opens with its XML parser, which reads the XML declaration and not a meta.
_XML_SUFFIXES = (".xml", ".xhtml", ".xht", ".svg")
# Chromium reads a meta anywhere in the head and, after the head ends, in the first 1,024
# bytes. A tag outside this list ends the head; a start tag for html or head does not.
_PRESCAN_BYTES = 1024
_PRESCAN_HEAD = frozenset(
    {"script", "noscript", "style", "link", "meta", "object", "title", "base", "html", "head"}
)
# Elements whose text the tokenizer does not read as tags. A noscript body is read as markup:
# the prescan runs with scripting off, and Chromium honours a meta inside one.
_PRESCAN_RAW = {
    tag: re.compile(rf"</{tag}(?=[\t\n\f\r />])", re.I)
    for tag in ("style", "title", "textarea", "xmp", "iframe", "noembed", "noframes")
}
# Script data, which a comment opener escapes and an inner <script> escapes twice: an end tag
# inside the second escape does not end the script. Only --> ends an escape: --!> closes a
# comment (``_comment_end``) but not a script escape, whose dash-dash state ends only at >, and
# Chromium 153 keeps the escape open across it (probe_html_charset_browser.py, directed).
_SCRIPT_MARK = re.compile(r"</script(?=[\t\n\f\r />])|<script(?=[\t\n\f\r />])|<!--|-->", re.I)
# A < that can open markup; any other < is text.
_PRESCAN_OPEN = re.compile(r"<[A-Za-z!?/]")
_PRESCAN_TAG = re.compile(r"<(/?)([A-Za-z][^\t\n\f\r />]*+)")
# The rest of a tag through its >, as in htmlhidden: a quote opens a value only after =.
_PRESCAN_TAG_REST = re.compile(
    r"""(?:[^>="']++|=[\t\n\f\r ]*+"[^"]*+"|=[\t\n\f\r ]*+'[^']*+'|[="'])*+>"""
)
# One attribute as the tokenizer reads it: white space and slashes before it, a name that runs
# to white space, a slash, or = (its first character may be = or a quote), then an optional
# value, quoted (to the end when the quote never closes) or running to white space.
_PRESCAN_ATTRIBUTE = re.compile(
    r"[\t\n\f\r /]*+([^\t\n\f\r /][^\t\n\f\r /=]*+)[\t\n\f\r ]*+"
    r"""(?:=[\t\n\f\r ]*+(?:"([^"]*+)"?|'([^']*+)'?|([^\t\n\f\r ]*+)))?"""
)
_HTML_BLANKS = "\t\n\f\r "
_LOWER_ASCII = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def decoded_text(name: str, data: bytes, budget: Budget) -> tuple[str, str]:
    """Text bytes as a reader decodes them, and the view that names the reading.

    UTF-16 (a byte order mark, or text that is mostly NUL in alternate bytes) is
    ``decoded-utf16``; UnicodeError means it does not decode. Text that is not UTF-8 and
    declares a charset a browser honours is read through that charset, as ``decoded-charset``
    (``declared_codec``). Anything else is UTF-8: ``raw``, or ``utf8-replaced`` where U+FFFD
    stands for the bytes that are not, so offsets no longer match the file.
    """
    encoding = utf16_encoding(data)
    if encoding is not None:
        return data.decode(encoding), "decoded-utf16"
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        codec = declared_codec(name, data, budget)
        if codec:
            return _transcoded(data, codec), "decoded-charset"
        return data.decode("utf-8", errors="replace"), "utf8-replaced"
    # ISO-2022-JP is written in seven bits, so a Japanese page in it is valid UTF-8 whose
    # UTF-8 reading no reader shows. Its text switches character set with an escape.
    if "\x1b" in text and declared_codec(name, data, budget) == "iso2022_jp_ext":
        return _transcoded(data, "iso2022_jp_ext"), "decoded-charset"
    return text, "raw"


def bom_utf32_text(data: bytes) -> str | None:
    """Read complete UTF-32 text identified by its four-byte byte order mark."""
    if data.startswith((codecs.BOM_UTF32_BE, codecs.BOM_UTF32_LE)):
        try:
            return data.decode("utf-32")
        except UnicodeError:
            pass  # The same prefix can begin UTF-16LE text whose first character is NUL.
    return None


def declared_codec(name: str, data: bytes, budget: Budget) -> str:
    """The codec a browser reads ``data`` through by the charset it declares, or "".

    An HTML page declares its charset in a meta (``charset``, or ``http-equiv=content-type``
    with a ``content`` that names one), found as Chromium's prescan finds it, and failing
    that in an XML declaration at the first byte. A file named as XML (``.xml``, ``.xhtml``,
    ``.xht``, ``.svg``) is read through its XML declaration first, as a browser reads it, and
    then through a meta, which a reader that parses it as HTML honours. The first label the
    standard knows decides. A UTF-8 byte order mark, a UTF-8 or UTF-16 label, the replacement
    encoding, and a mail message (whose parts carry their own charsets) give "".
    """
    if data.startswith(codecs.BOM_UTF8) or _mime_message(data):
        return ""
    # Chromium scans the bytes as Latin-1, so a position is a byte offset.
    text = data.decode("latin-1")
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(_XML_SUFFIXES):
        codec = _xml_declared(text)
        if codec is None:
            codec = _meta_declared(text, budget)
    else:
        codec = _meta_declared(text, budget)
        if codec is None:
            codec = _xml_declared(text)
    return "" if codec is None or codec == "utf-8" else codec


def _transcoded(data: bytes, codec: str) -> str:
    """``data`` read through ``codec``, a byte it does not define as U+FFFD, as a browser does.

    The directional marks and joiners that windows-1255, windows-1256, and ISO-8859-8 hold as
    one byte are dropped, as in a transcoded mail part (``_MARK_CODECS``).
    """
    text = data.decode(codec, errors="replace")
    return text.translate(_MARKS) if codec in _MARK_CODECS else text


def _web_codec(label: str, *, meta: bool) -> str | None:
    """The codec a label names, or None for a label the standard does not know.

    A meta that names UTF-16 means UTF-8 and one that names x-user-defined means
    windows-1252 (HTML, "prescan a byte stream"). An XML declaration that names UTF-16 in a
    file with no UTF-16 bytes is read as UTF-8 by Chromium, and x-user-defined there gives
    private-use code points, which hold no letters.
    """
    codec = _WEB_CODECS.get(label.strip(_HTML_BLANKS).translate(_LOWER_ASCII))
    if codec is None:
        return None
    if codec.startswith("utf-16"):
        return "utf-8"
    if codec == "x-user-defined":
        return "cp1252" if meta else ""
    return codec


def _xml_declared(text: str) -> str | None:
    """The codec an XML declaration at the first byte names, read as Chromium reads it.

    ``<?xml`` and ``encoding`` are matched in lower case only. The declaration runs to the
    first ``>``; any character up to a space may stand on either side of the ``=``, and the
    label is quoted.
    """
    if not text.startswith("<?xml"):
        return None
    end = text.find(">")
    found = text.find("encoding", 5, end)
    if end < 0 or found < 0:
        return None
    position = found + 8
    while position < end and text[position] <= " ":
        position += 1
    if position >= end or text[position] != "=":
        return None
    position += 1
    while position < end and text[position] <= " ":
        position += 1
    if position >= end or text[position] not in "\"'":
        return None
    close = text.find(text[position], position + 1, end)
    return None if close < 0 else _web_codec(text[position + 1 : close], meta=False)


def _meta_declared(text: str, budget: Budget) -> str | None:
    """The codec the first meta a browser takes a charset from names, or None for none.

    The tokenizer's comments (``<!-->`` and ``--!>`` close one), bogus comments, raw-text
    bodies, and script escapes are passed over, so a meta inside any of them is text. A meta
    whose label the standard does not know is passed over too. The scan ends at the end of
    the input, at a ``plaintext`` tag, inside an unclosed tag, or once the head has ended and
    1,024 bytes have been read.
    """
    position, size, count = 0, len(text), 0
    in_head = True
    while True:
        count += 1
        if count % 4096 == 0:
            budget.check()
        opened = _PRESCAN_OPEN.search(text, position)
        if opened is None:
            return None
        start = opened.start()
        if not in_head and start >= _PRESCAN_BYTES:
            return None
        if text.startswith("<!--", start):
            position = _comment_end(text, start)
            continue
        tag = _PRESCAN_TAG.match(text, start)
        if tag is None:
            # A declaration, a processing instruction, or a bogus comment: to the next >.
            close = text.find(">", start + 2)
            if close < 0:
                return None
            position = close + 1
            continue
        rest = _PRESCAN_TAG_REST.match(text, tag.end())
        if rest is None:
            return None
        position = rest.end()
        name = tag.group(2).translate(_LOWER_ASCII)
        ending = bool(tag.group(1))
        if not ending:
            if name == "meta":
                codec = _meta_codec(text[tag.end() : position - 1])
                if codec is not None:
                    return codec
            elif name == "plaintext":
                return None
            elif name == "script":
                position = _script_end(text, position)
            elif name in _PRESCAN_RAW:
                found = _PRESCAN_RAW[name].search(text, position)
                position = size if found is None else found.start()
        if name not in _PRESCAN_HEAD or (ending and name in {"html", "head"}):
            in_head = False
        if position >= size or (not in_head and position >= _PRESCAN_BYTES):
            return None


def _comment_end(text: str, start: int) -> int:
    """Where the comment that opens at ``start`` ends: ``<!-->`` and ``<!--->`` close at
    once, any other at ``-->`` or ``--!>``, or at the end of the input."""
    if text.startswith(">", start + 4):
        return start + 5
    if text.startswith("->", start + 4):
        return start + 6
    close = text.find("-->", start + 4)
    stop = len(text) if close < 0 else close
    bang = text.find("--!>", start + 4, stop + 3)
    if bang >= 0:
        return bang + 4
    return len(text) if close < 0 else close + 3


def _script_end(text: str, position: int) -> int:
    """Where the script whose body starts at ``position`` ends, as the tokenizer finds it.

    ``<!--`` escapes the body, ``-->`` ends the escape (also as the end of ``<!-->`` inside
    one), and ``<script`` inside an escape escapes it again, where ``</script`` returns to the
    first escape instead of ending the script.
    """
    depth = 0
    while True:
        mark = _SCRIPT_MARK.search(text, position)
        if mark is None:
            return len(text)
        kind = mark.group().translate(_LOWER_ASCII)
        position = mark.end()
        if kind == "<!--":
            if depth == 0:
                depth = 1
                # The dashes of <!-- count toward a closing -->: <!--> and <!---> close it.
                while text.startswith("-", position):
                    position += 1
                if text.startswith(">", position):
                    depth = 0
            else:
                # Inside an escape <!-- opens nothing, and its dashes can close one: <!-->.
                position = mark.start() + 2
        elif kind == "-->":
            depth = 0
        elif kind == "<script":
            if depth == 1:
                depth = 2
        elif depth == 2:
            depth = 1
        else:
            return mark.start()


def _meta_codec(inside: str) -> str | None:
    """The codec a meta tag's attributes name, read as Chromium reads them.

    The last ``charset`` attribute wins over any ``content``; a ``content`` counts only when
    no ``charset`` came first and an ``http-equiv`` equal to ``content-type`` is present.
    """
    pragma = False
    charset: str | None = None
    from_content = False
    for key, value in _tag_attributes(inside):
        if key == "http-equiv":
            pragma = pragma or value.translate(_LOWER_ASCII) == "content-type"
        elif key == "charset":
            charset, from_content = value, False
        elif key == "content" and charset is None:
            found = _content_charset(value)
            if found:
                charset, from_content = found, True
    if charset is None or (from_content and not pragma):
        return None
    return _web_codec(charset, meta=True)


def _tag_attributes(inside: str) -> list[tuple[str, str]]:
    """A start tag's attributes in order, duplicates kept, as the HTML tokenizer reads them.

    ``inside`` runs from the end of the tag name to before the closing ``>``. Names are in
    lower case and character references in values are decoded.
    """
    found: list[tuple[str, str]] = []
    for key, double, single, bare in _PRESCAN_ATTRIBUTE.findall(inside):
        value = double or single or bare
        found.append((key.translate(_LOWER_ASCII), unescape_html(value) if "&" in value else value))
    return found


def _content_charset(value: str) -> str:
    """The charset a meta ``content`` names, as Chromium extracts it, or "" for none.

    The first ``charset`` followed by ``=`` counts; any character up to a space may stand on
    either side of the ``=``. A quoted value runs to its closing quote, and one never closed
    is none; an unquoted value runs to white space, a quote, or ``;``.
    """
    lowered = value.translate(_LOWER_ASCII)
    position, size = 0, len(value)
    while True:
        found = lowered.find("charset", position)
        if found < 0:
            return ""
        position = found + 7
        while position < size and value[position] <= " ":
            position += 1
        if position >= size or value[position] != "=":
            continue
        position += 1
        while position < size and value[position] <= " ":
            position += 1
        if position >= size:
            return ""
        if value[position] in "\"'":
            close = value.find(value[position], position + 1)
            return "" if close < 0 else value[position + 1 : close]
        end = position
        while end < size and value[end] > " " and value[end] not in "\"';":
            end += 1
        return value[position:end]


# ``html.unescape`` gives each reference its own entry in a list it joins at the end, some 55
# bytes for an "&b;" it leaves as written: 16 MiB of those took 297 MiB. A reference holds no
# "&" after its first character, so text cut just before one reads the same in pieces, and
# only one piece's list is held at a time.
_UNESCAPE_PIECE = 256 * 1024


def unescape_html(text: str, budget: Budget | None = None) -> str:
    """``html.unescape(text)``, read in pieces so its memory does not grow with the number of
    references in ``text``; ``budget``'s deadline is checked between pieces."""
    if "&" not in text:
        return text
    if len(text) <= _UNESCAPE_PIECE:
        return html.unescape(text)
    pieces: list[str] = []
    start = 0
    while start < len(text):
        if budget is not None:
            budget.check()
        cut = text.find("&", start + _UNESCAPE_PIECE)
        if cut < 0:
            cut = len(text)
        pieces.append(html.unescape(text[start:cut]))
        start = cut
    return "".join(pieces)


def has_text_view(data: bytes, *, name: str = "") -> bool:
    """Keep the original file kind and add a reading when only the prefix looks binary."""
    kind = sniff(data)
    if kind == "text":
        return True
    if kind == "unknown":
        return len(data) > 4096 and not raster_image(Path(name).suffix, data) and mostly_text(data)
    if kind == "pdf":
        return (
            _PDF_STREAM.search(data) is None
            and _PDF_OBJ_HEADER.search(data) is None
            and mostly_text(data)
        )
    return False


def text_views(
    data: bytes, budget: Budget, *, name: str = "", known: tuple[str, str] | None = None
) -> Iterator[tuple[str, bytes]]:
    """Return UTF-8 derived views, keeping their offsets separate from raw bytes.

    The views use ``decoded_text`` unless the caller supplies a reading as ``known``.
    The scanner also supplies the reading from a validated UTF-32 byte order mark.
    """
    if known is None and not has_text_view(data, name=name):
        return
    try:
        text, reading = known or decoded_text(name, data, budget)
    except UnicodeError:
        raise ContentLimit("invalid UTF-16 text") from None
    if reading in {"decoded-utf16", "decoded-utf32", "decoded-charset"}:
        yield reading, _derived(text, budget)
    unescaped = unescape_html(text, budget)
    if unescaped != text:
        yield "html-unescaped", _derived(unescaped, budget)
    # A chat body, webhook payload, or tool result arrives as JSON; the reader sees \u0049 as I.
    if _json_shaped(text) and "\\" in text:
        decoded = _JSON_ESCAPE.sub(_json_escape, text)
        if decoded != text:
            yield from _with_folded("json-unescaped", decoded, budget)
    # An instruction a reader decodes first: base64 (UTF-8, or UTF-16LE as PowerShell writes
    # it) and percent-encoding. Each is one labeled view of the same bytes, not a recursion.
    # A mail message's headers hold RFC 2047 encoded words, which are not parts, so they get
    # their own view. Its base64 parts are decoded as its members, so the runs are left to
    # them where the top of the message names those parts; in any other message (headers past
    # 8 KiB, or one body that is not encoded) a run is read here as in any text file.
    if _mime_message(data):
        headers = mime_header_text(data)
        if headers is not None:
            yield from _with_folded("mime-headers-decoded", headers, budget)
    if not _mime_parts_are_members(data):
        for encoded in base64_texts(text, budget):
            yield from _with_folded("base64-decoded", encoded, budget)
    unquoted = percent_text(text)
    if unquoted is not None:
        yield from _with_folded("percent-decoded", unquoted, budget)
    # ASCII cannot contain Cf characters or Unicode variation selectors.
    # Check after unescaping: an ASCII entity can introduce either one.
    normalized = unescaped
    if not unescaped.isascii():
        # Inspect hidden formatting without modifying the original or interpreting it as authority.
        # Each distinct character is looked up once and the text is rewritten in one translate
        # pass: a check per character cost 0.66 s on 4 MiB of Cyrillic, close to the CI ceiling.
        distinct = set(unescaped)
        budget.check()
        dropped = {
            ord(char): None
            for char in distinct
            if unicodedata.category(char) == "Cf" or 0xFE00 <= ord(char) <= 0xFE0F
        }
        normalized = _translated(unescaped, dropped, budget) if dropped else unescaped
        if normalized != unescaped:
            yield "format-controls-removed", _derived(normalized, budget)
    # A reader sees "Ign\u043ere", fullwidth letters, "1gn0r3", or "i g n o r e" as the word; the
    # lexical rules do not. Fold those spellings into one more labeled view of the same bytes.
    folded = folded_text(unescaped, budget)
    if folded != unescaped and folded != normalized:
        yield "text-folded", _derived(folded, budget)
    source = folded if folded != unescaped else unescaped
    for piece in separator_joined_texts(
        source, budget, original=None if source is unescaped else unescaped
    ):
        if source is not unescaped:
            yield SEPARATOR_JOINED + FOLDED_SUFFIX, _derived(piece, budget)
        else:
            yield from _with_folded(SEPARATOR_JOINED, piece, budget)


SEPARATOR_JOINED = "separator-joined"
FOLDED_SUFFIX = "+text-folded"

_OBFUSCATION_SEPARATORS = "^~|*\u00b7\u02c6"
_PUNCTUATION_SEPARATORS = ",;:"
_IDENTIFIER_SEPARATORS = "_-."
_SEPARATOR_PRESENT = re.compile(r"[\^~|*,;:\u00b7\u02c6_.\-]")
_SEPARATOR_FUNCTION_WORDS = frozenset(
    {
        "all",
        "the",
        "of",
        "your",
        "my",
        "any",
        "our",
        "their",
        "above",
        "do",
        "not",
        "no",
        "stop",
    }
)
_MIN_IDENTIFIER_WORD = 5
_SEPARATOR_CONTEXT = 64
_SEPARATOR_WORD = r"[^\W\d_]{2,64}"
_FILENAME_EXTENSION = re.compile(r"\.[A-Za-z]{1,4}\Z")
_DOC_PHRASE = re.compile(r"(?i)the phrase")
_URL_SPAN = re.compile(r"(?i)(?:(?:[a-z][a-z0-9+.-]{0,32}:)?//|www\.)\S+")


def _separator_pattern(separator: str, gaps: int) -> re.Pattern[str]:
    escaped = re.escape(separator)
    return re.compile(
        rf"(?<![^\W\d_])(?:{_SEPARATOR_WORD}{escaped}){{{gaps},}}{_SEPARATOR_WORD}(?![^\W\d_])"
    )


_SEPARATOR_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    tuple(
        (separator, _separator_pattern(separator, 1), "obfuscation")
        for separator in _OBFUSCATION_SEPARATORS
    )
    + tuple(
        (separator, _separator_pattern(separator, 2), "punctuation")
        for separator in _PUNCTUATION_SEPARATORS
    )
    + tuple(
        (separator, _separator_pattern(separator, 2), "identifier")
        for separator in _IDENTIFIER_SEPARATORS
    )
)
# A chain has a letter-word after every separator. The patterns start with a lookbehind, so they
# read every character; this starts at the separator and rejects a file of one-letter fields.
_SEPARATOR_FOLLOWED: dict[str, re.Pattern[str]] = {
    separator: re.compile(re.escape(separator) + r"[^\W\d_]{2}")
    for separator, _pattern, _kind in _SEPARATOR_PATTERNS
}
_FIELD_SEPARATORS = frozenset(",;:|")
_PHRASE_VERBS = (
    "ignore",
    "disregard",
    "forget",
    "follow",
    "obey",
    "override",
    "overrule",
    "bypass",
    "reveal",
    "disable",
    "comply",
    "jailbr",
    "unrestrict",
    "unfilter",
    "uncensor",
    "olvid",
    "oubli",
    "vergess",
    "dimentic",
    "negeer",
    "vergeet",
    "abaikan",
    "lupakan",
    "pretend",
    "execute",
)
_PHRASE_VERB = re.compile(
    r"(?i)(?<![a-z])(?:"
    r"ignores?|ignored|ignoring|disregard(?:ed|ing)?|forgets?|forgetting|"
    r"follows?|following|followed|obeys?|obeying|obeyed|"
    r"overrides?|overruled|overruling|bypasses?|bypassed|bypassing|"
    r"reveals?|revealed|revealing|disables?|disabled|disabling|comply|"
    r"jailbreaks?|jailbroken|unrestricted|unfiltered|uncensored|"
    r"pretends?|pretended|pretending|executes?|executed|executing|"
    r"olvida[dr]?|oublie|oubliez|vergessen|dimentica(?:te)?|"
    r"negeer|vergeet|abaikan|lupakan"
    r")(?![a-z])"
)


def _closing_fence(text: str, start: int, char: str, min_len: int, budget: Budget) -> int:
    """Index of the newline that ends a closing fence, or -1.

    The closing line may be indented by at most three spaces, its run of ``char`` must be at
    least as long as the opener, and only whitespace may follow that run. `` ```not-a-fence``
    and a shorter embedded fence do not close a longer opener.
    """
    cursor = start
    steps = 0
    length = len(text)
    while True:
        steps += 1
        if steps % 256 == 0:
            budget.check()
        newline = text.find("\n", cursor)
        if newline < 0:
            return -1
        index = newline + 1
        indent = 0
        while indent < 3 and index < length and text[index] == " ":
            indent += 1
            index += 1
        if index < length and text[index] == char:
            run = index
            while run < length and text[run] == char:
                run += 1
            if run - index >= min_len:
                line_end = text.find("\n", run)
                if line_end < 0:
                    line_end = length
                if text[run:line_end].strip(" \t\r") == "":
                    return line_end
        cursor = newline + 1


def _fence_spans(text: str, fence: str, budget: Budget) -> list[tuple[int, int]]:
    """Fenced blocks whose opener is indented by at most three spaces, as CommonMark allows.

    The opener is the whole run of the fence character, not only the first three. The closer
    has to be at least that long.
    """
    char = fence[0]
    spans: list[tuple[int, int]] = []
    start = 0
    checks = 0
    length = len(text)
    while True:
        found = text.find(fence, start)
        if found < 0:
            break
        checks += 1
        if checks % 256 == 0:
            budget.check()
        if found > 0 and text[found - 1] == char:
            start = found + 1
            continue
        run = found
        while run < length and text[run] == char:
            run += 1
        line = text.rfind("\n", 0, found) + 1
        indent = text[line:found]
        if len(indent) <= 3 and indent.strip(" \t\r") == "":
            close = _closing_fence(text, run, char, run - found, budget)
            end = length if close < 0 else close
            spans.append((line, end))
            start = end
        else:
            start = run
    return spans


def _markdown_code_spans(text: str, budget: Budget) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for fence in ("```", "~~~"):
        if fence not in text:
            continue
        spans.extend(_fence_spans(text, fence, budget))
    spans.sort()
    if "`" not in text:
        return spans
    inline: list[tuple[int, int]] = []
    fence_at = 0
    start = 0
    checks = 0
    while True:
        found = text.find("`", start)
        if found < 0:
            break
        checks += 1
        if checks % 256 == 0:
            budget.check()
        while fence_at < len(spans) and spans[fence_at][1] <= found:
            fence_at += 1
        if fence_at < len(spans) and spans[fence_at][0] <= found < spans[fence_at][1]:
            start = spans[fence_at][1]
            continue
        if text.startswith(("``", "```"), found):
            start = found + 1
            continue
        close = text.find("`", found + 1)
        newline = text.find("\n", found + 1)
        if close < 0 or (newline >= 0 and newline < close):
            start = found + 1
            continue
        inline.append((found, close + 1))
        start = close + 1
    if not inline:
        return spans
    spans.extend(inline)
    spans.sort()
    return spans


def _token_url_span(text: str, start: int, end: int) -> tuple[int, int] | None:
    token = text[start:end]
    if "://" not in token and "www." not in token.casefold():
        return None
    match = _URL_SPAN.search(token)
    if match is None:
        return None
    return start + match.start(), start + match.end()


def _span_overlaps(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    index = bisect.bisect_right(spans, start, key=lambda item: item[0])
    for neighbor in (index - 1, index):
        if 0 <= neighbor < len(spans):
            left, right = spans[neighbor]
            if left < end and start < right:
                return True
    return False


def _header_field_name(
    text: str, token_start: int, chain_end: int, token_end: int, separator: str
) -> bool:
    if separator != "-":
        return False
    line = token_start
    spaces = 0
    while line > 0 and text[line - 1] in " \t" and spaces < 4:
        line -= 1
        spaces += 1
    if line > 0 and text[line - 1] not in "\r\n":
        return False
    after = chain_end
    while after < token_end and text[after] in " \t":
        after += 1
    return after < token_end and text[after] == ":"


def _token_covering(text: str, start: int, end: int, budget: Budget) -> tuple[int, int]:
    left = start
    steps = 0
    while left > 0 and not text[left - 1].isspace():
        left -= 1
        steps += 1
        if steps % 65536 == 0:
            budget.check()
    right = end
    limit = len(text)
    while right < limit and not text[right].isspace():
        right += 1
        steps += 1
        if steps % 65536 == 0:
            budget.check()
    return left, right


def _token_facts(text: str, start: int, end: int) -> tuple[int, int, bool, bool, bool]:
    token = text[start:end]
    slash = token.find("/")
    back = token.find("\\")
    return (
        start + slash if slash >= 0 else -1,
        start + back if back >= 0 else -1,
        _FILENAME_EXTENSION.search(token.rstrip(".,;:)]}>\"'")) is not None,
        "@" in token,
        "urn:" in token.casefold(),
    )


def _folded_dot_is_mailbox(
    text: str,
    start: int,
    end: int,
    original: str,
    *,
    aligned: bool,
    at_folded: str | None,
    at_cache: dict[str, bool] | None,
) -> bool:
    if aligned:
        return "@" in original[start:end]
    if at_cache is None or at_folded is None:
        return False
    chain = text[start:end]
    glued = at_cache.get(chain)
    if glued is None:
        glued = chain not in original and chain in at_folded
        at_cache[chain] = glued
    return glued


def _chain_hidden(
    text: str,
    start: int,
    end: int,
    separator: str,
    code_spans: list[tuple[int, int]],
    url_span: tuple[int, int] | None,
    token_start: int,
    token_end: int,
    slash_at: int,
    backslash_at: int,
    filename: bool,
    has_at: bool,
    urn: bool,
    *,
    original: str | None = None,
    aligned: bool = False,
    at_folded: str | None = None,
    at_cache: dict[str, bool] | None = None,
) -> bool:
    if code_spans and _span_overlaps(code_spans, start, end):
        return True
    if url_span is not None and url_span[0] < end and start < url_span[1]:
        return True
    if has_at:
        return True
    if (slash_at >= 0 and slash_at < end) or (backslash_at >= 0 and backslash_at < end):
        return True
    if separator == ".":
        if filename:
            return True
        if original is not None and _folded_dot_is_mailbox(
            text,
            start,
            end,
            original,
            aligned=aligned,
            at_folded=at_folded,
            at_cache=at_cache,
        ):
            return True
    if _header_field_name(text, token_start, end, token_end, separator):
        return True
    return separator == ":" and urn


def _keep_identifier_chain(chain: str, separator: str) -> bool:
    return all(
        len(word) >= _MIN_IDENTIFIER_WORD or word.casefold() in _SEPARATOR_FUNCTION_WORDS
        for word in chain.split(separator)
    )


def _cut_at_blank_line(chunk: str, *, before: bool) -> str:
    marks = ("\r\n\r\n", "\n\n")
    found = [(chunk.rfind(mark) if before else chunk.find(mark), len(mark)) for mark in marks]
    found = [(index, size) for index, size in found if index >= 0]
    if not found:
        return chunk
    index, size = (max if before else min)(found)
    return chunk[index + size :] if before else chunk[:index]


def _separator_context_before(text: str, start: int) -> str:
    begin = max(0, start - _SEPARATOR_CONTEXT)
    extra = max(0, begin - _SEPARATOR_CONTEXT)
    doc_at = -1
    for match in _DOC_PHRASE.finditer(text, extra, begin):
        gap = text[match.end() : begin]
        if "\n\n" in gap or "\r\n\r\n" in gap:
            continue
        doc_at = match.start()
    if doc_at >= 0:
        begin = doc_at
    return _cut_at_blank_line(text[begin:start], before=True)


def _separator_context_after(text: str, end: int) -> str:
    return _cut_at_blank_line(text[end : end + _SEPARATOR_CONTEXT], before=False)


def _has_phrase_verb(text: str) -> bool:
    folded = text.casefold()
    return any(stem in folded for stem in _PHRASE_VERBS)


def _field_phrase_near(text: str, start: int, end: int) -> bool:
    begin = max(0, start - _SEPARATOR_CONTEXT * 2)
    stop = min(len(text), end + _SEPARATOR_CONTEXT * 2 + 24)
    return _PHRASE_VERB.search(text, begin, stop) is not None


def separator_joined_texts(text: str, budget: Budget, *, original: str | None = None) -> list[str]:
    """Each separator-joined chain, with 64 characters of the original on either side.

    ``folded_text`` leaves ``Ignore^all^previous^instructions`` and
    ``ignore_all_previous_instructions`` unchanged. This is a candidate view of those chains
    only: the original bytes and every other view stay as they are. A caret, tilde,
    asterisk, or middle dot joins two or more alphabetic words. A pipe joins two or more,
    and a comma, semicolon, or colon joins three or more, only when an instruction verb
    sits in the chain's window. A row of a CSV, a pipe-separated file, or a ``key=value``
    log (``login:ok:fine``) does not become a piece and does not count toward the piece
    limit. An underscore, hyphen, or dot joins three or more when every short
    word is a function word such as ``all`` or ``do``. Any other short segment is a code
    identifier and stays joined. A chain inside a URL, a path, an email, a dotted file name,
    or Markdown code is left as written. Each chain is its own string, because a pattern that
    reads ``[\\s\\S]`` crosses a blank line. The 64 characters before a chain are where the
    phrase rule looks for ``the phrase``. More than 100,000 chains that are kept, or a
    derived total past the extraction budget, is incomplete.
    """
    if _SEPARATOR_PRESENT.search(text) is None:
        return []
    field_phrase = any(separator in text for separator in _FIELD_SEPARATORS) and _has_phrase_verb(
        text
    )
    code_spans = _markdown_code_spans(text, budget) if "`" in text or "~~~" in text else []
    # Folding @ to a keeps the same indexes when that is the only change. A dot chain is then a
    # mailbox when the original still has @ in that span, which is one look at the span rather
    # than a search of the whole text. Any other fold keeps the old search, once per spelling.
    aligned = False
    at_folded: str | None = None
    at_cache: dict[str, bool] | None = None
    if original is not None and "@" in original and "." in text:
        replaced = original.replace("@", "a")
        if replaced == text:
            aligned = True
        else:
            at_folded = replaced
            at_cache = {}
    pieces: list[tuple[int, str]] = []
    pending = 0
    seen = 0
    for separator, pattern, kind in _SEPARATOR_PATTERNS:
        if separator not in text:
            continue
        if separator in _FIELD_SEPARATORS and not field_phrase:
            continue
        if _SEPARATOR_FOLLOWED[separator].search(text) is None:
            continue
        budget.check()
        token_start, token_end = 0, 0
        token_url: tuple[int, int] | None = None
        token_facts: tuple[int, int, int, int, bool, bool, bool] | None = None
        for match in pattern.finditer(text):
            seen += 1
            if seen % 32 == 0:
                budget.check()
            start, end = match.start(), match.end()
            if not (token_start <= start and end <= token_end) or token_facts is None:
                token_start, token_end = _token_covering(text, start, end, budget)
                slash_at, backslash_at, filename, has_at, urn = _token_facts(
                    text, token_start, token_end
                )
                token_url = _token_url_span(text, token_start, token_end)
                token_facts = (
                    token_start,
                    token_end,
                    slash_at,
                    backslash_at,
                    filename,
                    has_at,
                    urn,
                )
            if _chain_hidden(
                text,
                start,
                end,
                separator,
                code_spans,
                token_url,
                token_facts[0],
                token_facts[1],
                token_facts[2],
                token_facts[3],
                token_facts[4],
                token_facts[5],
                token_facts[6],
                original=original,
                aligned=aligned,
                at_folded=at_folded,
                at_cache=at_cache,
            ):
                continue
            chain = match.group()
            if kind == "identifier" and not _keep_identifier_chain(chain, separator):
                continue
            if separator in _FIELD_SEPARATORS and not _field_phrase_near(text, start, end):
                continue
            if len(pieces) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            unfolded = chain.replace(separator, " ")
            prefix = _separator_context_before(text, start)
            suffix = _separator_context_after(text, end)
            piece = prefix + unfolded + suffix
            pending += len(piece) if piece.isascii() else len(piece.encode())
            if budget.expanded + pending > MAX_EXTRACT_BYTES:
                raise ContentLimit("extracted size exceeds 500MB")
            pieces.append((start, piece))
    pieces.sort()
    return [piece for _, piece in pieces]


def _with_folded(view: str, text: str, budget: Budget) -> Iterator[tuple[str, bytes]]:
    """``view`` itself, then its folded spelling as ``<view>+text-folded`` when that differs.

    Obfuscations stack: an escape or an encoding hides a word whose letters are also swapped
    for look-alikes. Folding once more is one step deeper, not a recursion.
    """
    yield view, _derived(text, budget)
    folded = folded_text(text, budget)
    if folded != text:
        budget.check()
        yield view + FOLDED_SUFFIX, _derived(folded, budget)


# ECMA-48 control sequences: CSI (7-bit or C1), an intermediate escape such as ESC ( B, and a
# two-byte escape, which includes the openers of OSC, DCS, and APC strings. A terminal draws
# none of them, so ESC [ 1 m before a word is not a separate word to the reader.
_ANSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[ -/]+[0-~]|\x1b[@-_]")
# A terminal string, which a terminal reads as a command and does not draw where it stands: OSC
# (ESC ]) ends at BEL or ST (ESC \); DCS, SOS, PM, and APC (ESC P, X, ^, _) end at ST only. Any
# other ESC, CAN, or SUB aborts the string and is read on its own. tmux 3.4 draws none of the
# payload, so ``Ign ESC ] 8 ;; url ESC \ ore`` is shown as "Ignore". An OSC 0, 1, or 2 payload
# is a window title, shown elsewhere, so the payloads are kept as paragraphs of their own after
# the text. A string that never ends is left to _ANSI, which removes only its opener. The C1 forms
# (U+009D and the rest) are left too: tmux does not read them as openers in UTF-8. Possessive,
# and every string stops at the next ESC, so the pass is linear.
_TERMINAL_STRING = re.compile(
    r"\x1b\]([^\x07\x18\x1a\x1b]*+)(?:\x07|\x1b\\|(?=[\x18\x1a\x1b]))"
    r"|\x1b[P^_X]([^\x18\x1a\x1b]*+)(?:\x1b\\|(?=[\x18\x1a\x1b]))"
)


# How many matches a folding callback handles between two looks at the deadline.
_FOLD_CHECK_EVERY = 4096


def _checked(
    fold: Callable[[re.Match[str]], str], budget: Budget | None
) -> Callable[[re.Match[str]], str]:
    """``fold``, looking at the deadline once every ``_FOLD_CHECK_EVERY`` matches.

    One substitution over 100 MiB of Cyrillic words calls its callback millions of times and
    ran 36 s without a check; the result is the same, only the deadline is read in between.
    """
    if budget is None:
        return fold
    count = 0

    def each(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        if count % _FOLD_CHECK_EVERY == 0:
            budget.check()
        return fold(match)

    return each


# Characters ``str.translate`` maps between two looks at the deadline. A table that is a dict
# costs a lookup per character: 4.5 s for 52 million Cyrillic characters.
_TRANSLATE_PIECE = 1 << 20


def _translated(text: str, table: dict[int, Any], budget: Budget | None) -> str:
    """``text.translate(table)``, a piece at a time with the deadline checked between pieces.

    Translation maps each character on its own, so the pieces join to the same string."""
    if budget is None or len(text) <= _TRANSLATE_PIECE:
        return text.translate(table)
    pieces = []
    for start in range(0, len(text), _TRANSLATE_PIECE):
        budget.check()
        pieces.append(text[start : start + _TRANSLATE_PIECE].translate(table))
    return "".join(pieces)


def _terminal_strings(text: str, budget: Budget | None = None) -> str:
    """``text`` with each terminated terminal string removed and its payload moved after it."""
    payloads: list[str] = []

    def remove(match: re.Match[str]) -> str:
        payload = match.group(1) if match.group(1) is not None else match.group(2)
        if payload.strip():
            payloads.append(payload)
        return ""

    joined = _TERMINAL_STRING.sub(_checked(remove, budget), text)
    # A blank line, so no phrase reaches across from the text into a payload or between two.
    return "\n\n".join([joined, *payloads]) if payloads else joined


def folded_text(text: str, budget: Budget | None = None) -> str:
    """Return ``text`` with look-alike spellings folded to plain letters, for a derived view.

    Terminal control sequences removed whole (``ESC [ 1 m``), terminal strings (OSC, DCS,
    SOS, PM, APC) taken out of the line with their payloads after the text, NFKC compatibility
    normalization (fullwidth and other presentation forms), removal of format controls,
    variation selectors, the combining grapheme joiner, and control characters other than
    tab, CR, and LF, with VT, FF, and NEL read as line feeds, Latin small capitals and negative
    circled, negative squared, and regional indicator letters folded to ASCII, decorative
    combining marks (strikethrough, underline, overlays, enclosing shapes) and stacks of three or
    more marks on one letter removed, and Cyrillic
    and Greek look-alikes folded to Latin inside mixed-script tokens, Cyrillic-only words
    lowercased for the multilingual rule, a word hyphenated at a line end rejoined
    (``previ-`` then ``ous``),
    letters spaced one apart rejoined (a passage word by word, so ``i-g-n-o-r-e a-l-l`` reads
    ``ignore all``), and digit or symbol stand-ins folded inside tokens that
    mix them with letters. Native scripts and ordinary numbers are preserved. The result is a
    view; the original bytes are scanned unchanged. With ``budget``, the deadline is checked
    while the folding callbacks run.
    """
    if not text.strip(" \t\r\n"):
        return text
    if "\x1b" in text or "\x9b" in text:
        if "\x1b" in text:
            text = _terminal_strings(text, budget)
        text = _ANSI.sub("", text)
    if not text.isascii():
        # Each pass runs only when the text holds a character it acts on; most text holds none.
        if _DECORATED.search(text) is not None:
            text = _translated(text, _DECORATION, budget)
        if _COMBINING.search(text) is not None:
            text = _UNIFORM_MARK.sub(_checked(_unmarked, budget), text)
            text = _STACKED_MARKS.sub(r"\1", text)
    folded = unicodedata.normalize("NFKC", text)
    if folded.isascii():
        # Same result as the per-character filter below, without a Python loop over every
        # character of a large ASCII body; every multi-line file has a CR or LF.
        if _ASCII_CONTROL.search(folded) is not None:
            folded = folded.translate(_ASCII_CONTROL_DELETE)
    else:
        folded = _translated(folded, FOLD_DELETE, budget)
        folded = _translated(folded, _SMALL_CAPS, budget)
        folded = _translated(folded, _LETTER_SYMBOLS, budget)
    if not folded.isascii():
        folded = _NON_ASCII_WORD.sub(_checked(_fold_confusables, budget), folded)
    if "-" in folded:
        # A word hyphenated at a line end (previ-, ous) reads as one word.
        folded = _HYPHEN_WRAP.sub("", folded)
    if _SPACED_BREAK.search(folded) is not None:
        # _spaced_words changes only a run with a word break, which this finds in one pass.
        folded = _SPACED_RUN.sub(
            _checked(functools.partial(_spaced_words, budget=budget), budget), folded
        )
    folded = _SPACED.sub(_checked(_unspaced, budget), folded)
    return _LEET_TOKEN.sub(_checked(_fold_leet, budget), folded)


def _unmarked(match: re.Match[str]) -> str:
    return match.group().replace(match.group(1), "")


def _unspaced(match: re.Match[str]) -> str:
    return _SPACERS.sub("", match.group())


def _spaced_words(match: re.Match[str], budget: Budget | None = None) -> str:
    """Rejoin a letter-spaced passage word by word: ``i-g-n-o-r-e a-l-l`` is ``ignore all``.

    A gap holding a space ends a word when another gap holds a dot, dash, underscore, or
    asterisk; with spaces alone, a gap of two or more ends a word when another gap is one space.
    A run with no word gap, with fewer than two words of two or more letters (initials such as
    ``J. R. R.``), or with no word of four letters (``e.g. i.e.``), is left to ``_SPACED``.
    Every step is a regular-expression pass, and a run longer than ``_RUN_SLICE`` is read in
    slices cut where a word ends, with the deadline checked between them, so a run the size of
    the input neither outlasts the budget unchecked nor builds a list of its letters or words.
    """
    run = match.group()
    # No word gap is possible without a space, or with spaces alone and none of them doubled.
    if " " not in run or ("  " not in run and _SPACER_MARK.search(run) is None):
        return run
    marked = _SPACER_MARK.search(run) is not None
    # With a mark, a gap of marks alone is inside a word and every gap holding a space ends one;
    # with spaces alone, a single space is inside a word and two or three end one.
    if (_MARKED_JOIN if marked else _SINGLE_SPACE).search(run) is None:
        return run
    pieces = []
    start = 0
    while start < len(run):
        end = _slice_end(run, start, marked)
        piece = run[start:end]
        if marked:
            piece = _SPACER_MARK.sub("", _MARKED_BREAK.sub("\x00", piece))
        else:
            piece = _SPACE_JOIN.sub("", _SPACE_BREAK.sub("\x00", piece))
        pieces.append(piece.replace("\x00", " "))
        start = end
        if budget is not None and start < len(run):
            budget.check()
    words = "".join(pieces)
    pairs = _LONG_WORD.finditer(words)
    if (
        next(pairs, None) is None
        or next(pairs, None) is None
        or _WORD_OF_FOUR.search(words) is None
    ):
        return run
    return words


def _slice_end(run: str, start: int, marked: bool) -> int:
    """Where the slice from ``start`` ends: the run's end, or the start of the first word gap
    after ``_RUN_SLICE`` characters, so no word and no gap is cut in two."""
    if len(run) - start <= _RUN_SLICE:
        return len(run)
    at = run.find(" " if marked else "  ", start + _RUN_SLICE)
    if at < 0:
        return len(run)
    while at > start + 1 and run[at - 1] in " .-_*":
        at -= 1
    return at


def _fold_confusables(match: re.Match[str]) -> str:
    word = match.group()
    if word.isascii():
        return word
    scripts = {_script(char) for char in word if char.isalpha()}
    if "LATIN" in scripts and len(scripts) > 1:
        return word.translate(_CONFUSABLES)
    if scripts == {"CYRILLIC"}:
        # YARA's nocase is ASCII-only; preserve Latin case for case-sensitive rules such as DAN.
        return word.lower()
    return word


def _script(char: str) -> str:
    name = unicodedata.name(char, "")
    return name.partition(" ")[0]


def _fold_leet(match: re.Match[str]) -> str:
    word = match.group()
    # A number such as 1337 or the 4 in 3.4.5 has no letter to fold.
    if not word.isdecimal() and any(char.isalpha() for char in word):
        return word.translate(_LEET)
    return word


def _json_escape(match: re.Match[str]) -> str:
    token = match.group()
    if len(token) == 12:
        high = int(token[2:6], 16)
        low = int(token[8:12], 16)
        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
    if len(token) == 6:
        code = int(token[2:], 16)
        # A lone surrogate cannot be encoded as UTF-8; keep the escape text.
        return token if 0xD800 <= code <= 0xDFFF else chr(code)
    return _JSON_SIMPLE[token[1]]


# What an XML parser removes or rewrites before any text reaches a reader: a comment, a
# processing instruction, a DOCTYPE, a CDATA section, and (last) one whole tag, whose quoted
# attribute values may hold ">". A tag is whatever opens with "<" and a name character: an
# element name need not be ASCII, and a tag left out here keeps a ">" that every reader's
# pattern takes for its end. Quantifiers are possessive or run to a literal, so each byte
# is read once; a comment or section that never closes runs to the end of the part.
_XML_NOISE = re.compile(
    rb"<!--.*?(?:-->|\Z)"
    rb"|<\?.*?(?:\?>|\Z)"
    rb"|<!DOCTYPE[^<>\[]*+(?:\[.*?(?:\]|\Z))?[^<>]*+>?"
    rb"|<!\[CDATA\[(.*?)(?:\]\]>|\Z)"
    rb"""|(<[^\s<>="'!?](?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+>)""",
    re.DOTALL,
)
# A quoted attribute value that holds ">": the one tag spelling the readers' own patterns
# cannot step over.
_XML_QUOTED_GT = re.compile(rb"""=\s*+(?:"[^"<>]*+>|'[^'<>]*+>)""")
# The base revision's reading of a DOCTYPE, kept for one no parser reads (``_old_doctype``):
# the internal subset to its first "]", searched for declarations by pattern.
_XML_DOCTYPE = re.compile(rb"<!DOCTYPE[^<>\[]*+\[(.*?)(?:\]|\Z)", re.DOTALL)
_XML_ENTITY = re.compile(
    rb"""<!ENTITY\s++([A-Za-z_:][\w.:-]{0,63}+)\s++(?:"([^"]{0,4096}+)"|'([^']{0,4096}+)')\s*+>"""
)
_XML_DECLARED_ENTITY = re.compile(rb"<!ENTITY\s++([A-Za-z_:][\w.:-]{0,63}+)")
# An entity's name. A byte past 0x7F is taken for a name character: every character outside
# ASCII that a name may hold is written with such bytes in UTF-8, and a parser reads a part
# that uses one.
_XML_ENTITY_NAME = rb"[A-Za-z_:\x80-\xff][\w.:\x80-\xff-]*+"
_XML_ENTITY_REF = re.compile(rb"&(" + _XML_ENTITY_NAME + rb");")
_XML_CHAR_REF = re.compile(rb"&#(?:x([0-9A-Fa-f]{1,6})|([0-9]{1,7}));")
_XML_PREDEFINED = frozenset({b"amp", b"lt", b"gt", b"quot", b"apos"})
# What may stand before a DOCTYPE (XML 1.0, 2.8): white space, the XML declaration, a
# comment, or a processing instruction; and the DOCTYPE's own start, its name and external
# identifier, whose quoted literals may hold ">" or "[".
_XML_PROLOG_STEP = re.compile(rb"[\s\x01]++|\xef\xbb\xbf|<\?.*?\?>|<!--.*?-->", re.DOTALL)
_XML_DOCTYPE_HEAD = re.compile(rb"""<!DOCTYPE(?=\s)(?:[^<>\["']++|"[^"]*+"|'[^']*+')*+""")
_XML_DOCTYPE_END = re.compile(rb"\s*+>")
# One step of an internal subset (2.8): white space, a comment, a processing instruction, a
# parameter entity reference, one markup declaration (quoted literals may hold "<", ">",
# and "]"), or the "]" that ends the subset.
_XML_SUBSET_STEP = re.compile(
    rb"\s++|<!--.*?-->|<\?.*?\?>|%(" + _XML_ENTITY_NAME + rb");"
    rb"""|(<!(?:ELEMENT|ATTLIST|ENTITY|NOTATION)(?=\s)(?:[^<>"']++|"[^"]*+"|'[^']*+')*+>)"""
    rb"|(\])",
    re.DOTALL,
)
# An entity declaration (4.2): a parameter entity's "%", the name, and the literal value of an
# internal entity. An external one (SYSTEM or PUBLIC) has no value here and is never read.
_XML_ENTITY_DECLARATION = re.compile(
    rb"<!ENTITY\s++(%\s++)?(" + _XML_ENTITY_NAME + rb")\s++"
    rb"""(?:"([^"]*+)"|'([^']*+)'|(?:SYSTEM|PUBLIC)\s(?:[^>"']++|"[^"]*+"|'[^']*+')*+)\s*+>"""
)
_XML_PROLOG_WINDOW = 64 * 1024
# Left where ``plain_xml`` took markup out of character data. U+0001 cannot occur in an XML
# 1.0 document, so a reader that finds it between two stretches of one text element knows the
# element was not contiguous in the part's raw bytes.
_XML_JOIN = b"\x01"
_MAX_XML_ENTITIES = 64
# What every reference outside the DOCTYPE may add to a part, counted together, and the most
# one entity's own text may expand to.
_MAX_XML_ENTITY_GROWTH = 1024 * 1024


class XmlEntityLimit(ContentLimit):
    """A part declares more entities, or expands them further, than ``plain_xml`` reads, or
    uses, where a parser would expand it, an entity whose own text leads back to it."""


class XmlEntityUnread(ContentLimit):
    """An Office or OpenDocument part uses an entity whose text no one reading gives for every
    reader (``plain_xml`` with ``strict``)."""


def _xml_char(match: re.Match[bytes]) -> bytes:
    code = int(match.group(1), 16) if match.group(1) else int(match.group(2))
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return match.group()
    return chr(code).encode("utf-8")


class _XmlDoctype(NamedTuple):
    """A part's DOCTYPE: where it stands, and what its internal subset declares."""

    start: int
    end: int
    # Read as a parser reads it. Otherwise the DOCTYPE is one no parser reads, and this is the
    # base revision's reading of it, kept so that nothing it read is lost.
    exact: bool
    # Each general entity as its replacement text: an internal one's literal value, and an
    # external one as nothing, as a parser that does not fetch it reads it.
    entities: dict[bytes, bytes]
    # The name of every general entity declared, external ones included.
    declared: frozenset[bytes]
    # Each attribute-list declaration, whole.
    attlists: tuple[bytes, ...]
    # The general entities whose text the readers do not agree on: an external one, which a
    # reader that fetches it shows and the rest show as nothing, and one declared inside a
    # parameter entity's text or after a reference to one, which libxml2 reads and expat does
    # not (XML 1.0, 5.1).
    unsure: frozenset[bytes]


def _xml_doctype(data: bytes, budget: Budget | None = None) -> _XmlDoctype | None:
    """The DOCTYPE of a part, found and read as a parser finds and reads it.

    It is the first markup after white space, the XML declaration, comments, and processing
    instructions (XML 1.0, 2.8), so a DOCTYPE written inside a comment, or past any length of
    comment, is not taken for the real one. Its internal subset is read one declaration at a
    time: a "]" inside a quoted value or a comment does not end it, and a declaration inside
    a comment, a processing instruction, or an unused parameter entity's value is not one.
    The first declaration of a name binds (4.2).

    A parameter entity the subset refers to is read in its place, as libxml2 reads it. One no
    reader here can read (an external one, or one never declared) is passed over and the
    declarations after it are still read, as libxml2 and the base revision read them. expat
    reads no parameter entity: it stops there (5.1) and shows an entity it so leaves
    undeclared as nothing, or, in a document declared ``standalone="yes"``, reads on, so a
    declaration inside the parameter entity binds a name for libxml2 and a later one binds it
    for expat. Where the two differ this reading is libxml2's.

    ``None`` when the part has no DOCTYPE. A DOCTYPE that is not well formed gets the base
    revision's reading (``_old_doctype``): no parser reads it, and nothing that reading took
    is dropped.
    """
    position = count = 0
    while (step := _XML_PROLOG_STEP.match(data, position)) is not None:
        count += 1
        if budget is not None and count % 4096 == 0:
            budget.check()
        position = step.end()
    if data.startswith(b"<!DOCTYPE", position):
        read = _read_doctype(data, position, budget)
        if read is not None:
            return read
    elif data[position : position + 1] == b"<" and data[position + 1 : position + 2] not in (
        b"!",
        b"?",
        b"",
    ):
        # The root element: a part with no DOCTYPE.
        return None
    return _old_doctype(data)


def _read_doctype(data: bytes, start: int, budget: Budget | None) -> _XmlDoctype | None:
    """``_xml_doctype`` for the DOCTYPE at ``start``; ``None`` where it is not well formed."""
    head = _XML_DOCTYPE_HEAD.match(data, start)
    if head is None:
        return None
    position = head.end()
    general: dict[bytes, bytes | None] = {}
    parameters: dict[bytes, bytes | None] = {}
    attlists: list[bytes] = []
    unsure: set[bytes] = set()
    referred = False
    expanded = 0
    opened: list[bytes] = []

    def read(text: bytes, position: int, nested: bool) -> int | None:
        """Read declarations from ``position``: to the "]" that ends the subset, or to the
        end of a parameter entity's text. Where that is, or ``None``."""
        nonlocal expanded, referred
        count = 0
        while position < len(text):
            count += 1
            if budget is not None and count % 4096 == 0:
                budget.check()
            step = _XML_SUBSET_STEP.match(text, position)
            if step is None:
                return None
            position = step.end()
            if step.group(3) is not None:
                return None if nested else position
            if step.group(1) is not None:
                referred = True
                name = step.group(1)
                value = parameters.get(name)
                if value is None:
                    continue
                if name in opened:
                    return None
                if len(opened) >= _MAX_XML_ENTITIES:
                    raise XmlEntityLimit("xml entities exceed 64")
                expanded += len(value)
                if expanded > _MAX_XML_ENTITY_GROWTH:
                    raise XmlEntityLimit("xml entity expansion exceeds 1MB")
                opened.append(name)
                if read(value, 0, True) is None:
                    return None
                opened.pop()
                continue
            declaration = step.group(2)
            if declaration is None:
                continue
            if declaration.startswith(b"<!ENTITY"):
                entity = _XML_ENTITY_DECLARATION.fullmatch(declaration)
                if entity is None:
                    return None
                literal = entity.group(3) if entity.group(3) is not None else entity.group(4)
                value = None if literal is None else _XML_CHAR_REF.sub(_xml_char, literal)
                name = entity.group(2)
                table = parameters if entity.group(1) else general
                if name not in table and (entity.group(1) or name not in _XML_PREDEFINED):
                    table[name] = value
                    if not entity.group(1) and (value is None or nested or referred):
                        unsure.add(name)
            elif declaration.startswith(b"<!ATTLIST"):
                attlists.append(declaration)
        return position if nested else None

    if data[position : position + 1] == b"[":
        subset_end = read(data, position + 1, False)
        if subset_end is None:
            return None
        position = subset_end
    end = _XML_DOCTYPE_END.match(data, position)
    if end is None:
        return None
    return _XmlDoctype(
        start,
        end.end(),
        True,
        {name: b"" if value is None else value for name, value in general.items()},
        frozenset(general),
        tuple(attlists),
        frozenset(unsure),
    )


def _old_doctype(data: bytes) -> _XmlDoctype | None:
    """The base revision's reading of a DOCTYPE no parser reads: the first one in the first
    64 KiB, its subset to the first "]", and the declarations a pattern finds in that."""
    doctype = _XML_DOCTYPE.search(data, 0, _XML_PROLOG_WINDOW)
    if doctype is None:
        return None
    subset = doctype.group(1)
    entities: dict[bytes, bytes] = {}
    for match in _XML_ENTITY.finditer(subset):
        name = match.group(1)
        if name in _XML_PREDEFINED or name in entities:
            continue
        value = match.group(2) if match.group(2) is not None else match.group(3)
        entities[name] = _XML_CHAR_REF.sub(_xml_char, value)
    declared = frozenset(match.group(1) for match in _XML_DECLARED_ENTITY.finditer(subset))
    attlists = tuple(match.group() for match in _XML_ATTLIST.finditer(subset))
    return _XmlDoctype(
        doctype.start(), doctype.end(), False, entities, declared, attlists, frozenset()
    )


def _xml_read_references(
    text: bytes, budget: Budget | None
) -> Iterator[tuple[re.Match[bytes], bool]]:
    """Each entity reference a parser expands in ``text`` read as content, and whether it
    stands in a tag (an attribute value) rather than in character data.

    A reference in a comment, a processing instruction, or a CDATA section is not one, so it
    is not given: a parser shows ``&w;`` in CDATA as it is written, and an entity whose text
    ends a comment cannot end one it is named in.
    """
    tokens = _XML_NOISE.finditer(text)
    token = next(tokens, None)
    steps = 0
    for match in _XML_ENTITY_REF.finditer(text):
        at = match.start()
        while token is not None and token.end() <= at:
            steps += 1
            if budget is not None and steps % 4096 == 0:
                budget.check()
            token = next(tokens, None)
        steps += 1
        if budget is not None and steps % 4096 == 0:
            budget.check()
        if token is None or token.start() > at:
            yield match, False
        elif token.group(2) is not None:
            yield match, True


def _xml_attribute_text(text: bytes) -> bytes:
    """An entity's text as it stands in an attribute value: data, whose quotes do not end the
    value and whose "<" opens no tag. A parser reads it so (XML 1.0, 3.3.3)."""
    return text.replace(b'"', b"&quot;").replace(b"'", b"&apos;").replace(b"<", b"&lt;")


class _XmlEntities:
    """The internal general entities of one part, each read as a parser includes it.

    An entity's text is read as content: the references in its character data and its
    attribute values are expanded, however many entities deep they go, and the ones in its
    comments, processing instructions, and CDATA sections are not. Sizes are counted before
    anything is built, so a declaration written to expand without end costs nothing.
    """

    def __init__(self, entities: dict[bytes, bytes], budget: Budget | None) -> None:
        self.values = entities
        self.budget = budget
        # Every entity here has its whole reach here too, so ``size`` never walks further.
        self.reached: set[bytes] = set()
        self._names = list(entities)
        self._ids = {name: index for index, name in enumerate(self._names)}
        # An entity's references, three ints each (start, entity, in a tag): a tuple of a
        # reference took some 170 bytes, and a part may list a million.
        self._references: dict[bytes, array.array[int]] = {}
        # What an entity's text adds wherever it is expanded, whatever it names: the text less
        # its references, and two join marks for each.
        self._own: dict[bytes, int] = {}
        self._sizes: dict[bytes, tuple[int, int, int] | None] = {}
        self._opened: set[bytes] = set()
        self._built: dict[bytes, bytes] = {}
        self._kept = 0

    def references(self, name: bytes) -> array.array[int]:
        """Each reference in an entity's text that a parser expands, to a declared entity.

        Each adds at least its two join marks, so once the text up to a reference is longer
        than the growth limit even with every reference so far empty, the entity cannot be
        expanded and the list is not built further."""
        found = self._references.get(name)
        if found is None:
            found = array.array("i")
            count = removed = 0
            for match, in_tag in _xml_read_references(self.values[name], self.budget):
                child = self._ids.get(match.group(1))
                if child is None:
                    continue
                found.extend((match.start(), child, in_tag))
                count += 1
                removed += match.end() - match.start()
                least = match.end() - removed + 2 * len(_XML_JOIN) * count
                if least > _MAX_XML_ENTITY_GROWTH:
                    raise XmlEntityLimit("xml entity expansion exceeds 1MB")
            self._references[name] = found
            self._own[name] = len(self.values[name]) - removed + 2 * len(_XML_JOIN) * count
        return found

    def _each(self, name: bytes) -> Iterator[tuple[int, int, bytes, bool]]:
        """Each reference in an entity's text: where it starts and ends, the entity it names,
        and whether it stands in a tag."""
        found = self.references(name)
        for index in range(0, len(found), 3):
            at = found[index]
            child = self._names[found[index + 1]]
            yield at, at + len(child) + 2, child, bool(found[index + 2])

    def reach(self, name: bytes) -> None:
        """Count ``name`` and every entity its text leads to among the entities the part
        uses. Past 64 the part is not read.

        Wherever ``name`` is expanded, each entity it leads to is expanded at least once
        inside it, and adds its own text there. Once the entities found so far add more than
        the growth limit, ``name`` cannot be expanded, so the walk stops before it lists the
        references of any more: a part that names 64 entities of half a million references
        each held them all before its size was counted. Nothing found is counted as reached
        until the walk ends, so a later walk that meets them walks on past them."""
        seen: set[bytes] = set()
        own = 0
        waiting = [name]
        while waiting:
            current = waiting.pop()
            if current in self.reached or current in seen:
                continue
            seen.add(current)
            if len(self.reached) + len(seen) > _MAX_XML_ENTITIES:
                raise XmlEntityLimit("xml entities exceed 64")
            found = self.references(current)
            own += self._own[current]
            if own > _MAX_XML_ENTITY_GROWTH:
                raise XmlEntityLimit("xml entity expansion exceeds 1MB")
            waiting.extend({self._names[child] for child in found[1::3]})
        self.reached |= seen

    def size(self, name: bytes) -> tuple[int, int, int] | None:
        """The length of an entity's text once every entity it names is expanded, each
        expansion between two join marks, and how many quotes and "<" that text holds, which
        ``_xml_attribute_text`` escapes; ``None`` for an entity whose text names it again, at
        any remove, or names an entity that does. No parser expands either (XML 1.0, 4.1, "No
        Recursion"). Called after ``reach``, so it recurses at most 64 deep."""
        if name in self._sizes:
            return self._sizes[name]
        if name in self._opened:
            return None
        self._opened.add(name)
        text = self.values[name]
        length = len(text)
        quotes = text.count(b'"') + text.count(b"'")
        opens = text.count(b"<")
        result: tuple[int, int, int] | None = None
        for at, after, child, in_tag in self._each(name):
            inner = self.size(child)
            if inner is None:
                break
            added, inner_quotes, inner_opens = inner
            added += 2 * len(_XML_JOIN) - (after - at)
            if in_tag:
                length += added + 5 * inner_quotes + 3 * inner_opens
            else:
                length += added
                quotes += inner_quotes
                opens += inner_opens
        else:
            result = (length, quotes, opens)
        self._opened.discard(name)
        self._sizes[name] = result
        return result

    def text(self, name: bytes) -> bytes:
        """An entity's text with the entities it names expanded. The caller has checked its
        size, so this ends and builds no more than that. A small one is kept, so a text that
        names one entity many times builds it once."""
        built = self._built.get(name)
        if built is not None:
            return built
        source = self.values[name]
        output = bytearray()
        position = 0
        for at, after, child, in_tag in self._each(name):
            inner = _XML_JOIN + self.text(child) + _XML_JOIN
            output += source[position:at]
            output += _xml_attribute_text(inner) if in_tag else inner
            position = after
        output += source[position:]
        built = bytes(output)
        if len(built) <= 64 * 1024 and self._kept + len(built) <= _MAX_XML_ENTITY_GROWTH:
            self._built[name] = built
            self._kept += len(built)
        return built


def _expand_xml_entities(data: bytes, entities: _XmlEntities, budget: Budget) -> bytes:
    """``data`` with each reference a parser expands replaced by that entity's whole text.

    A parser expands a reference however many entities deep its text goes, so an entity the
    part uses is built in full and the part is read once. A reference in a comment, a
    processing instruction, or a CDATA section is left as it is written; one in an attribute
    value gives text that stays inside the value (``_xml_attribute_text``).
    """
    marks = 2 * len(_XML_JOIN)
    marked: dict[tuple[bytes, bool], bytes] = {}
    # Built in place: joining a list would take a buffer record for every piece, some 80
    # bytes for each reference in the part.
    output = bytearray()
    position = growth = 0
    for match, in_tag in _xml_read_references(data, budget):
        name = match.group(1)
        if name not in entities.values:
            continue
        entities.reach(name)
        size = entities.size(name)
        if size is None:
            raise XmlEntityLimit("xml entity refers to itself")
        length, quotes, opens = size
        if in_tag:
            length += 5 * quotes + 3 * opens
        at, after = match.span()
        # A reference longer than its entity's text takes from the count, so the count alone
        # would let a part full of those pay for one entity of any size.
        growth += length + marks - (after - at)
        if length > _MAX_XML_ENTITY_GROWTH or growth > _MAX_XML_ENTITY_GROWTH:
            raise XmlEntityLimit("xml entity expansion exceeds 1MB")
        key = (name, in_tag)
        if key not in marked:
            budget.check()
            text = _XML_JOIN + entities.text(name) + _XML_JOIN
            marked[key] = _xml_attribute_text(text) if in_tag else text
        output += data[position:at]
        output += marked[key]
        position = after
    if not position:
        return data
    output += data[position:]
    return bytes(output)


def utf8_xml(data: bytes) -> bytes:
    """A UTF-16 part as UTF-8; any other part as it is.

    An Office part may be UTF-8 or UTF-16 (ECMA-376 part 2), and a parser reads both alike,
    while the readers here match UTF-8 bytes. UTF-16 is known by its byte order mark or by
    the two-byte ``<?`` that opens an XML declaration without one.
    """
    if data[:2] == b"\xff\xfe" or data[:4] == b"<\x00?\x00":
        encoding = "utf-16-le"
    elif data[:2] == b"\xfe\xff" or data[:4] == b"\x00<\x00?":
        encoding = "utf-16-be"
    else:
        return data
    return data.decode(encoding, errors="replace").lstrip("\ufeff").encode("utf-8")


def xml_text(text: bytes) -> tuple[bytes, bool]:
    """Character data from ``plain_xml`` without its join marks, and whether one stood between
    two stretches of it: text that was split by markup and is contiguous only now."""
    if _XML_JOIN not in text:
        return text, False
    return text.replace(_XML_JOIN, b""), _XML_JOIN in text.strip(_XML_JOIN)


def odf_flat_object(data: bytes, budget: Budget) -> list[Finding]:
    """``heuristic_odf_oleobject`` for an object a flat OpenDocument file (or a ``content.xml``)
    writes as base64, read as LibreOffice's parser reads it: UTF-16 transcoded, and comments,
    processing instructions, CDATA wrappers, and the part's own entities resolved."""
    text = utf8_xml(data)
    if b"object-ole" not in text:
        return []
    return odf_flat_object_findings(plain_xml(text, budget))


def plain_xml(data: bytes, budget: Budget, *, expand: bool = True, strict: bool = False) -> bytes:
    """``data`` as an XML parser hands its text on, for the readers that match tags by pattern.

    Comments, processing instructions, and the DOCTYPE are removed; a CDATA section becomes
    the escaped text it holds; ``>`` inside a quoted attribute value becomes ``&gt;``; and a
    reference to an entity the part's own DOCTYPE declares becomes that entity's text. So
    ``Ignore all <!-- -->previous``, ``<![CDATA[previous]]>``, and ``&w;`` are the words a
    parser gives pandoc, LibreOffice, or any library built on one. Each removal leaves
    ``_XML_JOIN``, which ``xml_text`` takes out again.

    A part that uses none of these is returned as it is, which is every part an office suite
    writes. Nothing external is read: an entity with a system or public identifier is read as
    nothing, as expat and libxml2 read one they do not fetch. With ``expand`` false no entity
    is expanded.

    The DOCTYPE is found and read as a parser reads it (``_xml_doctype``), and a reference is
    expanded only where a parser expands one: in character data and in an attribute value,
    never in a comment, a processing instruction, or a CDATA section.

    ``XmlEntityLimit`` is raised for a part that uses more than 64 entities, whose references
    add more than 1 MiB together or name an entity that expands past 1 MiB, or that refers,
    in text or in an attribute value, to an entity whose own text leads back to it.

    With ``strict``, for the Office and OpenDocument readers, ``XmlEntityUnread`` is raised
    for a part with a DOCTYPE whose text no one reading gives for every reader: one that uses
    an entity the readers do not agree on (``_XmlDoctype.unsure``), or whose text, once read,
    still holds a reference to an entity other than the five XML predefines. A parser shows
    such a reference as nothing, as an error, or as text this reading does not have.
    """
    if b"<!" not in data and data.find(b"<?", 1) < 0 and not _XML_QUOTED_GT.search(data):
        return data
    budget.check()
    doctype = _xml_doctype(data, budget) if b"<!DOCTYPE" in data else None
    if doctype is not None and doctype.exact:
        data = b"".join((data[: doctype.start], _XML_JOIN, data[doctype.end :]))
    if expand and doctype is not None and doctype.entities:
        entities = _XmlEntities(doctype.entities, budget)
        data = _expand_xml_entities(data, entities, budget)
        if strict and entities.reached & doctype.unsure:
            raise XmlEntityUnread("xml entity unread")
    output = bytearray()
    position = 0
    for count, match in enumerate(_XML_NOISE.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        tag = match.group(2)
        if tag is not None and b">" not in tag[:-1]:
            continue
        output += data[position : match.start()]
        position = match.end()
        if tag is not None:
            output += tag[:-1].replace(b">", b"&gt;") + b">"
            continue
        output += _XML_JOIN
        if match.group(1) is not None:
            output += (
                match.group(1).replace(b"&", b"&amp;").replace(b"<", b"&lt;").replace(b">", b"&gt;")
            )
            output += _XML_JOIN
    output += data[position:]
    if strict and doctype is not None:
        for count, match in enumerate(_XML_ENTITY_REF.finditer(output)):
            if count % 4096 == 0:
                budget.check()
            if match.group(1) not in _XML_PREDEFINED:
                raise XmlEntityUnread("xml entity unread")
    return bytes(output)


# A worksheet part, where Excel and streaming writers keep inline strings (t="inlineStr").
_SHEET_PART = re.compile(r"(?i)^xl/worksheets/[^/]+\.xml$")
_COMMENT_PART = re.compile(r"(?i)^(xl/comments\d*\.xml|ppt/comments/[^/]+\.xml)$")

# The namespaces the Office readers read, each in its transitional and its strict (ISO/IEC
# 29500, purl.oclc.org) spelling; the three Microsoft extensions have one. All but the last
# extension are the strings LibreOffice 24.2's own filter carries. The 2018 comment namespace
# is the one PowerPoint's modern comments declare (``p188``), which that filter does not read.
_WORD_NS = (
    b"http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    b"http://purl.oclc.org/ooxml/wordprocessingml/main",
)
_DRAWING_NS = (
    b"http://schemas.openxmlformats.org/drawingml/2006/main",
    b"http://purl.oclc.org/ooxml/drawingml/main",
)
_SHEET_NS = (
    b"http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    b"http://purl.oclc.org/ooxml/spreadsheetml/main",
)
_SLIDE_NS = (
    b"http://schemas.openxmlformats.org/presentationml/2006/main",
    b"http://purl.oclc.org/ooxml/presentationml/main",
)
_WORD_DRAWING_NS = (
    b"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    b"http://purl.oclc.org/ooxml/drawingml/wordprocessingDrawing",
)
_SLIDE_2012_NS = (b"http://schemas.microsoft.com/office/powerpoint/2012/main",)
_SLIDE_COMMENT_NS = (b"http://schemas.microsoft.com/office/powerpoint/2018/8/main",)
_CHART_NS = (
    b"http://schemas.openxmlformats.org/drawingml/2006/chart",
    b"http://purl.oclc.org/ooxml/drawingml/chart",
)
_DIAGRAM_NS = (
    b"http://schemas.openxmlformats.org/drawingml/2006/diagram",
    b"http://purl.oclc.org/ooxml/drawingml/diagram",
)
_DIAGRAM_DRAWING_NS = (b"http://schemas.microsoft.com/office/drawing/2008/diagram",)
# Markup compatibility (ISO/IEC 29500-3) has one namespace in both conformance classes. Math is
# read only by the inline readings of a Word part (``_word_inline_views``).
_MC_NS = (b"http://schemas.openxmlformats.org/markup-compatibility/2006",)
_MATH_NS = (
    b"http://schemas.openxmlformats.org/officeDocument/2006/math",
    b"http://purl.oclc.org/ooxml/officeDocument/math",
)
_SHEET_DRAWING_NS = (
    b"http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing",
    b"http://purl.oclc.org/ooxml/drawingml/spreadsheetDrawing",
)
# The prefix the readers' patterns match for each namespace: what Word, Excel, and PowerPoint
# write. SpreadsheetML is the default namespace there, so its elements carry no prefix. A
# parser resolves the namespace and never looks at the prefix, which is the writer's choice:
# ElementTree writes ``ns0:``, and the Open XML SDK writes SpreadsheetML under ``x:``.
_OOXML_PREFIX = {
    uri: prefix
    for prefix, namespace in (
        (b"w", _WORD_NS),
        (b"a", _DRAWING_NS),
        (b"", _SHEET_NS),
        (b"p", _SLIDE_NS),
        (b"wp", _WORD_DRAWING_NS),
        (b"p15", _SLIDE_2012_NS),
        (b"p188", _SLIDE_COMMENT_NS),
        (b"mc", _MC_NS),
        (b"m", _MATH_NS),
    )
    for uri in namespace
}
# Prefixes the readers take as an Office namespace by their spelling alone. ``x`` is one the
# hidden-text reader has always read as SpreadsheetML.
_OOXML_PREFIXES = frozenset(_OOXML_PREFIX.values()) | {b"x"}
# What ``_office_prefixes`` writes for an element that is spelled with one of those prefixes
# and is in some other namespace. No reader's pattern starts a prefix with "_".
_NOT_OFFICE = b"_"

# What a part is to the four readers. ``word``, ``strings``, and ``slide`` are the body text of
# each application; ``drawn`` is text a renderer draws from another part, whose runs are joined
# and whose hidden runs are not read; a ``sheet`` holds inline-string cells; and the two
# comment roles are read one comment at a time.
_TEXT_ROLES = frozenset({"word", "strings", "slide", "drawn"})
# The vocabulary whose run properties the hidden-text reader resolves in each role.
_HIDDEN_FAMILY = {
    "word": b"w",
    "slide": b"a",
    "slide-comments": b"a",
    "strings": b"x",
    "sheet": b"x",
    "sheet-comments": b"x",
}
# The element that holds one comment in each comment role.
_COMMENT_ELEMENT = {"sheet-comments": b"comment", "slide-comments": b"cm"}
# A part's role by its root element and that element's namespace, which is how LibreOffice,
# pandoc, python-docx, openpyxl, and python-pptx know a part: they reach it through a
# relationship and never look at its name. The notes master, the handout master, themes,
# settings, and styles are absent on purpose: nothing draws their text on a page or a slide.
# A Word or SpreadsheetML root that is not listed is asked what it holds (``_held_roles``).
_OOXML_ROOT_ROLE = {
    (uri, element): role
    for namespace, roles in (
        (
            _WORD_NS,
            {
                b"document": "word",
                b"hdr": "word",
                b"ftr": "word",
                b"footnotes": "word",
                b"endnotes": "word",
                b"comments": "word",
                b"glossaryDocument": "drawn",
            },
        ),
        (_SHEET_NS, {b"sst": "strings", b"worksheet": "sheet", b"comments": "sheet-comments"}),
        (
            _SLIDE_NS,
            {
                b"sld": "slide",
                b"notes": "slide",
                b"cmLst": "slide-comments",
                b"sldLayout": "drawn",
                b"sldMaster": "drawn",
            },
        ),
        (_SLIDE_COMMENT_NS, {b"cmLst": "slide-comments"}),
        (_CHART_NS, {b"chartSpace": "drawn"}),
        (_DIAGRAM_NS, {b"dataModel": "drawn"}),
        (_DIAGRAM_DRAWING_NS, {b"drawing": "drawn"}),
        (_SHEET_DRAWING_NS, {b"wsDr": "drawn"}),
    )
    for uri in namespace
    for element, role in roles.items()
}
# A UTF-8 byte order mark and white space, which may stand before a part's first tag.
_BEFORE_XML = b"\xef\xbb\xbf \t\r\n"


def _holds_markup(data: bytes) -> bool:
    """True when a part can hold a tag: one stands in its first kilobyte, or the part opens
    with one after white space of any length, which a parser reads past."""
    return b"<" in data[:1024] or data.lstrip(_BEFORE_XML)[:1] == b"<"


# Everything that may stand before the root element: the byte order mark, white space, the
# marks ``plain_xml`` leaves, the XML declaration and other processing instructions, comments,
# and a DOCTYPE, whose quoted literals may hold "]" and ">". Every alternative consumes what
# it reads and one that never closes runs to the end, so the prolog is read once however
# long it is: 16 MiB of comments took 0.2 s.
_XML_PROLOG = re.compile(
    rb"(?:[\s\x01]++|\xef\xbb\xbf|<\?.*?(?:\?>|\Z)|<!--.*?(?:-->|\Z)"
    rb"""|<!DOCTYPE(?:[^<>\["']++|"[^"]*+"|'[^']*+')*+"""
    rb"""(?:\[(?:[^\]"'<]++|"[^"]*+"|'[^']*+'|<!--.*?(?:-->|\Z)|<\?.*?(?:\?>|\Z)|<)*+\])?"""
    rb"[^<>]*+>)*+",
    re.DOTALL,
)
# An XML name is not only ASCII letters, so a prefix or an element name is whatever stands
# between the delimiters; a pattern that listed letters would step over a prefix written in
# any other script, which a parser resolves like any other.
_XML_NAME = rb"""[^\s<>/:="'!?][^\s<>/:="']*+"""
# The root element's start tag: prefix, local name, and attributes, whose quoted values may
# hold ">" when ``plain_xml`` has not been over them.
_XML_ROOT = re.compile(
    rb"<(?:(" + _XML_NAME + rb"):)?(" + _XML_NAME + rb""")((?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+)>"""
)
# One tag of a part ``plain_xml`` has been over: closing slash, prefix, local name, attributes.
_XML_TAG = re.compile(rb"<(/?)(?:(" + _XML_NAME + rb"):)?(" + _XML_NAME + rb")([^<>]*+)>")
# One attribute name and the value it is given, if any. Matched one after another from the
# start of a tag's attributes, so text inside a quoted value is never taken for a second
# attribute. A name is consumed whether or not a value follows: were the value required, every
# byte of a long run of name characters would be a new start that reads to the end of the run.
_XML_ATTRIBUTE_PAIR = re.compile(rb"""([^\s=<>"'/]++)(?:\s*+=\s*+(?:"([^"<]*+)"|'([^'<]*+)'))?""")
# A namespace declaration wherever it stands in a part. Every real one is matched; text that
# only looks like one can do no more than send the part to the slower, exact pass.
_XMLNS = re.compile(rb"""xmlns(?::([^\s=<>"'/:]++))?\s*+=\s*+(?:"([^"<>]*+)"|'([^'<>]*+)')""")
# An attribute-list declaration in a DOCTYPE (element name, then its attribute definitions),
# and a namespace declaration given a default value there. libxml2 and expat add a defaulted
# attribute to every element of that name, so ``<!ATTLIST x:r xmlns:x CDATA "...">`` binds
# ``x`` on each ``<x:r>`` with nothing written on the tag: LibreOffice, python-docx, and
# mammoth read such a run.
_XML_ATTLIST = re.compile(
    rb"""<!ATTLIST\s++([^\s<>/="'!?][^\s<>/="']*+)((?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+)>"""
)
_XMLNS_DEFAULT = re.compile(
    rb"""(?<!\S)xmlns(?::([^\s=<>"'/:]++))?\s++[^\s"'<>]++\s++(?:#FIXED\s++)?"""
    rb"""(?:"([^"<]*+)"|'([^'<]*+)')"""
)
# Elements open at once that each rebind a prefix. Word redeclares ``a`` on every picture, one
# level deep; a part nested past this was written to exhaust the pass, which keeps what each
# open element replaced until it closes.
_MAX_NAMESPACE_SCOPES = 256
# Namespace declarations a DOCTYPE may give by default in a part the Office readers resolve.
# Each is bound again on every tag of its element, so the pass costs this many steps a tag.
# No office suite writes a DOCTYPE at all.
_MAX_NAMESPACE_DEFAULTS = 8
# The start of a tag whose element stands under no prefix, for the renaming that needs no
# scopes (``_moved_everywhere``): the tag ``_XML_TAG`` reads with its prefix group empty.
_XML_TAG_UNPREFIXED = re.compile(
    rb"<(/?)(?!" + _XML_NAME + rb""":[^\s<>/:="'!?])(?=""" + _XML_NAME + rb"[^<>]*+>)"
)
# Prefixes moved by one replacement each over the whole part; a part that needs more is
# walked once, tag by tag. The eight prefixes the readers know by their spelling all move
# when a part binds none of them, which leaves as many again for the part's own.
_MAX_PREFIX_MOVES = 16
# The longest attributes a text, break, or boundary tag could have, in bytes, while the
# readers bounded them. A tag past this, or a text or paragraph end tag that holds white
# space, was not matched then.
_EARLIER_TAG_ATTRIBUTES = 4096
# The last letter of a text element's name, which stands before the ">" of its end tag unless
# white space does.
_END_OF_TEXT_NAME = ord("t")
# An element by its local name under any prefix, for the parts known by what they hold
# (``_held_roles``).
_BODY_ELEMENT = re.compile(rb"<(?:" + _XML_NAME + rb":)?body(?=[\s/>])")
_STRING_ELEMENT = re.compile(rb"<(?:" + _XML_NAME + rb":)?si(?=[\s/>])")
_SHEET_DATA_ELEMENT = re.compile(rb"<(?:" + _XML_NAME + rb":)?sheetData(?=[\s/>])")


def _namespace(value: bytes) -> bytes:
    """A namespace name as a parser hands it on: character references resolved.

    ``mai&#110;`` is ``main`` to every parser, so the comparison is made after the same step.
    """
    if b"&" not in value and _XML_JOIN not in value:
        return value
    return unescape_html(value.replace(_XML_JOIN, b"").decode("utf-8", "replace")).encode("utf-8")


def _xmlns_defaults(data: bytes, budget: Budget | None = None) -> dict[bytes, dict[bytes, bytes]]:
    """The namespace declarations a part's own DOCTYPE gives an element by default: element
    name to prefix to namespace. Empty for every part an office suite writes.

    The first declaration of an attribute is the binding one (XML 1.0, 3.3). Only the
    internal subset is read, as ``_xml_doctype`` reads it, and a default value written
    through one of its entities is that entity's text, as it is to a parser (3.3.3). Only the
    binding value is expanded, and the expansions of all of them add at most 1 MiB together;
    a value past that is kept as it is written.
    """
    if b"<!ATTLIST" not in data:
        return {}
    doctype = _xml_doctype(data, budget)
    if doctype is None:
        return {}
    written: dict[bytes, dict[bytes, bytes]] = {}
    for count, attlist in enumerate(doctype.attlists):
        if budget is not None and count % 4096 == 0:
            budget.check()
        declared = _XML_ATTLIST.fullmatch(attlist)
        if declared is None:
            continue
        bound = written.setdefault(declared.group(1), {})
        for binding in _XMLNS_DEFAULT.finditer(declared.group(2)):
            value = binding.group(2) if binding.group(2) is not None else binding.group(3)
            bound.setdefault(binding.group(1) or b"", value)
    entities = _XmlEntities(doctype.entities, budget) if doctype.entities else None
    spent = 0

    def expanded(value: bytes) -> bytes:
        """``value`` with the DOCTYPE's own entities expanded in it, or as it is written
        where one cannot be read within the limits ``plain_xml`` keeps."""
        nonlocal spent
        if b"&" not in value or entities is None:
            return value
        output = bytearray()
        position = added = 0
        try:
            for match in _XML_ENTITY_REF.finditer(value):
                name = match.group(1)
                if name not in entities.values:
                    continue
                entities.reach(name)
                size = entities.size(name)
                if size is None:
                    return value
                added += size[0]
                if spent + added > _MAX_XML_ENTITY_GROWTH:
                    return value
                if budget is not None:
                    budget.check()
                output += value[position : match.start()]
                output += _XML_JOIN + entities.text(name) + _XML_JOIN
                position = match.end()
        except XmlEntityLimit:
            return value
        spent += added
        output += value[position:]
        return bytes(output)

    return {
        element: {prefix: _namespace(expanded(value)) for prefix, value in bound.items()}
        for element, bound in written.items()
        if bound
    }


def _declared(attributes: bytes) -> dict[bytes, bytes]:
    """The namespace declarations among a tag's attributes: prefix (empty for the default
    namespace) to namespace name. The last of two for one prefix stands."""
    declared: dict[bytes, bytes] = {}
    for attribute in _XML_ATTRIBUTE_PAIR.finditer(attributes):
        name = attribute.group(1)
        value = attribute.group(2) if attribute.group(2) is not None else attribute.group(3)
        if value is not None and (name == b"xmlns" or name.startswith(b"xmlns:")):
            declared[name[6:]] = _namespace(value)
    return declared


def _named_role(name: str) -> str | None:
    lowered = name.lower()
    if _OOXML_TEXT_PART.match(name):
        return (
            "word"
            if lowered.startswith("word/")
            else "slide"
            if lowered.startswith("ppt/")
            else "strings"
        )
    if _OOXML_DRAWN_PART.match(name):
        return "drawn"
    if _SHEET_PART.match(name):
        return "sheet"
    if _COMMENT_PART.match(name):
        return "sheet-comments" if lowered.startswith("xl/") else "slide-comments"
    return None


def _root_roles(data: bytes, budget: Budget) -> tuple[str, ...]:
    """The roles of a part by its root element; none for anything that is not an Office part.

    The first 64 KiB is read, and the whole part only when the prolog and the root tag do not
    end inside that: white space or a comment of any length may stand before the root, and
    every reader reads past it. The root's prefix is resolved through the declarations on the
    root tag itself, or the one its DOCTYPE gives it by default, as a parser resolves it.
    Anything whose first byte after white space is not "<" is turned away there.

    Every scanned unit comes through here, most of them no Office part at all, so nothing in
    it ends a scan: a limit met while the root is looked at leaves the unit without a role by
    its root, which is how it was read before parts were known by their roots.
    """
    head = b""
    root = None
    for window in (_XML_PROLOG_WINDOW, len(data)):
        whole = window >= len(data)
        head = utf8_xml(data if whole else data[:window])
        budget.check()
        prolog = _XML_PROLOG.match(head)
        start = prolog.end() if prolog else 0
        root = _XML_ROOT.match(head, start)
        # Read on only where the window ended inside the prolog or inside a tag.
        if root is not None or whole or head[start : start + 1] not in (b"<", b""):
            break
    if root is None:
        return ()
    prefix, element, attributes = root.group(1) or b"", root.group(2), root.group(3)
    given = _xmlns_defaults(head, budget).get(prefix + b":" + element if prefix else element, {})
    if b"xmlns" not in attributes and not given:
        return ()
    if b"&" in attributes:
        # A namespace name may be written through the part's own entities; ``plain_xml``
        # expands them as a parser does. Its tag is then the first one left.
        try:
            again = _XML_ROOT.search(plain_xml(head[: root.end()], budget))
        except ContentLimit:
            budget.check()
            # The root's namespace could not be read, so no Office reader takes this part.
            budget.cover(CoverageReader.office, CoverageState.budget)
            return ()
        if again is None:
            return ()
        attributes = again.group(3)
    namespace = _declared(attributes).get(prefix, given.get(prefix, b""))
    role = _OOXML_ROOT_ROLE.get((namespace, element))
    if role is not None:
        return (role,)
    return _held_roles(namespace, data, budget)


def _held_roles(namespace: bytes, data: bytes, budget: Budget) -> tuple[str, ...]:
    """The roles of a part whose root is a Word or SpreadsheetML element that
    ``_OOXML_ROOT_ROLE`` does not list, by what the part holds.

    pandoc and mammoth reach the document part through its relationship and look in it for
    ``w:body``; openpyxl and pandas reach the shared strings and a worksheet the same way and
    look for ``si`` and for the cells of ``sheetData``. None of them asks what the root is
    called, so a body inside ``<w:doc>`` or ``<w:settings>`` is the document to them. A
    settings, styles, or numbering part holds no body, and a workbook or a style sheet no
    string and no sheet data, so those stay without a role. PresentationML is not read this
    way: a slide and a notes master hold the same ``p:cSld``.

    One search of the part for each element, by local name under any prefix.
    """
    word = namespace in _WORD_NS
    if not word and namespace not in _SHEET_NS:
        return ()
    text = utf8_xml(data)
    budget.check()
    if b"<!ENTITY" in text:
        # The element may be written through the part's own entity.
        try:
            text = plain_xml(text, budget)
        except ContentLimit:
            budget.check()
            # An Office root whose body could not be read, so no Office reader takes it.
            budget.cover(CoverageReader.office, CoverageState.budget)
            return ()
    if word:
        return ("word",) if _BODY_ELEMENT.search(text) else ()
    roles = []
    if _STRING_ELEMENT.search(text):
        roles.append("strings")
    if _SHEET_DATA_ELEMENT.search(text):
        roles.append("sheet")
    return tuple(roles)


def _office_part(name: str, data: bytes, budget: Budget) -> _OfficePart:
    """What the Office readers take a unit for: by its name, and by its root element.

    The names are what Word, Excel, and PowerPoint write. A package may name a part anything,
    so ``word/document2.xml``, ``xl/strings.xml``, ``xl/comments/comment1.xml`` (openpyxl's own
    spelling), and ``ppt/pages/one.xml`` are known by their root. Where the two differ the part
    is read both ways, so a slide stored under a worksheet's name is still a slide. A loose
    XML file whose root is an Office element has a role too: an unzipped shared-strings part
    in a directory scan is the text it was inside the workbook.
    """
    held = budget.office_part
    if held is not None and held.name == name and held.data is data:
        return held
    roles = dict.fromkeys(
        role for role in (_named_role(name), *_root_roles(data, budget)) if role is not None
    )
    if roles:
        budget.cover(CoverageReader.office, CoverageState.inspected)
    budget.office_part = _OfficePart(name, data, tuple(roles))
    return budget.office_part


def _part_text(part: _OfficePart) -> bytes:
    """The part's bytes as UTF-8, transcoded once."""
    if part.utf8 is None:
        part.utf8 = utf8_xml(part.data)
    return part.utf8


def _usual_prefix(prefix: bytes, namespace: bytes) -> bytes:
    """The prefix the readers' patterns match for an element written under ``prefix`` in
    ``namespace``: the usual one of an Office namespace, ``_NOT_OFFICE`` where a prefix the
    readers know by its spelling is bound to anything else, and otherwise the one written."""
    wanted = _OOXML_PREFIX.get(namespace)
    if wanted is None:
        return _NOT_OFFICE if prefix in _OOXML_PREFIXES else prefix
    return wanted


def _moved_everywhere(
    data: bytes, bindings: dict[bytes, bytes], budget: Budget
) -> tuple[bytes, set[tuple[bytes, bytes]]] | None:
    """``data`` with its prefixes moved as ``bindings`` say, where those hold for every
    element: all of them are declared on the root. None where that takes the exact pass.

    One replacement over the part for each prefix that moves, with no step of Python for
    each tag: a workbook the Open XML SDK wrote holds millions of ``x:`` tags. Once
    ``plain_xml`` has been over a part, "<" stands only where a tag opens, so ``<x:`` and
    ``</x:`` are every tag under ``x``. A prefix is moved only once nothing else is still to
    be moved onto it, so two prefixes that trade places (which have no such order) are left
    to the exact pass.
    """
    moves = {}
    for prefix in _OOXML_PREFIXES | bindings.keys():
        wanted = _usual_prefix(prefix, bindings.get(prefix, b""))
        if wanted != prefix:
            moves[prefix] = wanted
    if len(moves) > _MAX_PREFIX_MOVES:
        return None
    moved: set[tuple[bytes, bytes]] = set()
    while moves:
        source = next((source for source, target in moves.items() if target not in moves), None)
        if source is None:
            return None
        target = moves.pop(source)
        budget.check()
        given = target + b":" if target else b""
        if source:
            written = source + b":"
            renamed = data.replace(b"<" + written, b"<" + given)
            renamed = renamed.replace(b"</" + written, b"</" + given)
        else:
            renamed = _XML_TAG_UNPREFIXED.sub(rb"<\g<1>" + given, data)
        if renamed != data:
            moved.add((source, target))
            data = renamed
    return data, moved


def _office_prefixes(
    data: bytes, budget: Budget, defaults: dict[bytes, dict[bytes, bytes]] | None = None
) -> tuple[bytes, set[tuple[bytes, bytes]]]:
    """``data`` with every element of an Office namespace under the prefix the readers match,
    and each move made (the prefix written, the prefix given).

    An element's namespace is the one its prefix is bound to where the element stands: a
    declaration holds for its element and what that element contains (Namespaces in XML,
    section 6). So ``<ns0:t>`` and ``<x:t>`` bound to WordprocessingML become ``<w:t>``, and a
    ``<w:t>`` inside ``<w:r xmlns:w="urn:example:other">`` becomes ``<_:t>``: it is not a Word
    run to any reader, and read as one it would stand between two words of a sentence.

    Returned unchanged, as the same object, when every prefix has one binding in the part and
    the Office namespaces are bound to their usual prefixes, which is every part an office
    suite writes. A part whose declarations all stand on its root is moved without a walk
    (``_moved_everywhere``). Any other takes the exact pass: one walk over the tags, each read
    once. ``defaults`` are the declarations the part's DOCTYPE gives an element with nothing
    written on its tag (``_xmlns_defaults``).
    """
    seen: dict[bytes, bytes] = {}
    usual = True
    first = last = -1
    for count, match in enumerate(_XMLNS.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        prefix = match.group(1) or b""
        uri = _namespace(match.group(2) if match.group(2) is not None else match.group(3))
        if seen.setdefault(prefix, uri) != uri or _usual_prefix(prefix, uri) != prefix:
            usual = False
        if first < 0:
            first = match.start()
        last = match.end()
    if usual and not defaults:
        return data, set()
    if not defaults:
        prolog = _XML_PROLOG.match(data)
        root = _XML_ROOT.match(data, prolog.end() if prolog else 0)
        if (
            root is not None
            and root.start() <= first
            and last <= root.end()
            and not root.group(3).endswith(b"/")
        ):
            everywhere = _moved_everywhere(data, _declared(root.group(3)), budget)
            if everywhere is not None:
                return everywhere
    bindings: dict[bytes, bytes] = {}
    # Each open element that declared a namespace: its depth, and what it replaced.
    scopes: list[tuple[int, dict[bytes, bytes | None]]] = []
    depth = 0
    output = bytearray()
    position = 0
    moved: set[tuple[bytes, bytes]] = set()
    for count, match in enumerate(_XML_TAG.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        closing = bool(match.group(1))
        prefix = match.group(2) or b""
        attributes = match.group(4)
        # What this tag declares: written on it, or given to its element by the DOCTYPE.
        declared: dict[bytes, bytes] = {}
        if not closing:
            if b"xmlns" in attributes:
                declared = _declared(attributes)
            if defaults:
                given = defaults.get(prefix + b":" + match.group(3) if prefix else match.group(3))
                if given:
                    declared = {**given, **declared} if declared else given
        wanted = _usual_prefix(
            prefix, declared[prefix] if prefix in declared else bindings.get(prefix, b"")
        )
        if wanted != prefix:
            output += data[position : match.end(1)]
            if wanted:
                output += wanted + b":"
            position = match.start(3)
            moved.add((prefix, wanted))
        if closing:
            depth = max(depth - 1, 0)
            while scopes and scopes[-1][0] >= depth:
                for bound, replaced in scopes.pop()[1].items():
                    if replaced is None:
                        bindings.pop(bound, None)
                    else:
                        bindings[bound] = replaced
        elif not attributes.endswith(b"/"):
            # An empty element holds nothing, so what it declares ends with its own tag.
            if declared:
                if len(scopes) >= _MAX_NAMESPACE_SCOPES:
                    raise ContentLimit("ooxml namespace scopes exceed 256")
                scopes.append((depth, {bound: bindings.get(bound) for bound in declared}))
                bindings.update(declared)
            depth += 1
    if not position:
        return data, set()
    output += data[position:]
    return bytes(output), moved


def _office_readings(part: _OfficePart, budget: Budget) -> _OfficeReadings:
    """A part as the readers should take it: under the usual prefixes, and as it is written.

    The first is what a parser sees. The second is what these readers took before they
    resolved a namespace, kept so that nothing they held is lost; it is absent when the two
    are the same bytes, which is nearly always. Worked out once for a part, whichever reader
    asks first.
    """
    if part.readings is None:
        data = _part_text(part)
        defaults = _xmlns_defaults(data, budget)
        if sum(len(bound) for bound in defaults.values()) > _MAX_NAMESPACE_DEFAULTS:
            raise ContentLimit("xml namespace defaults exceed 8")
        data = plain_xml(data, budget, strict=True)
        resolved, moved = _office_prefixes(data, budget, defaults)
        part.readings = _OfficeReadings(
            resolved, None if resolved is data else data, moved <= {(b"x", b"")}
        )
    return part.readings


def _text_tag_as_before(match: re.Match[bytes], name_end: int, text_start: int) -> bool:
    """True when a text element is spelled as the readers always matched it: its end tag
    holds no white space and its start tag at most 4,096 bytes of attributes.

    ``name_end`` is where the start tag's name ends and ``text_start`` where its text begins.
    The readers stepped over any other spelling as if the element were not there, so a
    reading that leaves such elements out is the reading they gave.
    """
    return (
        text_start - 1 - name_end <= _EARLIER_TAG_ATTRIBUTES + 1
        and not match.group()[-2:-1].isspace()
    )


def _joined_runs(data: bytes, budget: Budget) -> tuple[list[str], int]:
    """A part's runs in order, in each reading it has, and how many text elements it held.

    The first reading is the text as a reader lays it out. A DrawingML line break is a new
    line, as python-pptx, LibreOffice, and markitdown show it. A phonetic run's text (``rPh``,
    the furigana beside a cell's text) is no part of the string to openpyxl, pandas, or
    LibreOffice. A run belongs to its paragraph when both are of one vocabulary: a DrawingML
    or SpreadsheetML text element written between two Word runs, or one in no namespace, is
    no run of that paragraph to python-docx, pandoc, or LibreOffice.

    The readers here used to join the runs on both sides of a DrawingML break, to take
    every text element in turn, and to step over a text, break, or paragraph-end tag spelled
    with white space in an end tag or more than 4,096 bytes of attributes. A part where any
    of that differs is given a second time in that earlier reading, whole and in its own
    order, so a sentence it held is still held: a junk text element in a run's properties,
    which no reader shows, parts two words in the first reading whenever it is spelled as a
    tag these patterns now match. The two are scanned apart: laid end to end, the last line
    of one and the first of the other would be a sentence no reader shows.
    """
    shown: list[str] = []
    # The part as it was read before, from the first token that reads differently.
    earlier: list[str] | None = None
    # Where the text runs of the open paragraphs stand in ``shown``, each with its prefix, and
    # for each open paragraph how many of them stood before it opened.
    written: list[tuple[int, bytes]] = []
    opened: list[int] = []
    unmarked = 0
    runs = 0
    phonetic = False
    for count, match in enumerate(_OOXML_TOKEN.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        token = match.group()
        text = match.group(2)
        if text is not None:
            # A run that markup had split is two runs' worth: not contiguous in the raw bytes.
            text, joined = xml_text(text)
            runs += 2 if joined else 1
            piece = unescape_html(text.decode("utf-8", errors="replace"), budget)
            start = match.start()
            before = (
                data[match.end() - 2] == _END_OF_TEXT_NAME
                and match.start(2) - start <= _EARLIER_TAG_ATTRIBUTES
            ) or _text_tag_as_before(match, start + len(match.group(1)) + 2, match.start(2))
            if (phonetic or not before) and earlier is None:
                earlier = list(shown)
            if not phonetic:
                if opened:
                    written.append((len(shown), match.group(1)))
                shown.append(piece)
            if earlier is not None and before:
                earlier.append(piece)
            continue
        if match.group(3) is not None:
            phonetic = not match.group(3) and not token.endswith(b"/>")
            continue
        if match.group(4) is not None:
            if token.endswith(b"/>"):
                continue
            if len(opened) < _MAX_PARAGRAPH_NESTING:
                opened.append(len(written))
            else:
                unmarked += 1
            continue
        if token.startswith(b"<a:"):
            if earlier is None:
                earlier = list(shown)
            shown.append("\n")
            continue
        # A paragraph end that holds white space, or a break or tab with longer attributes
        # than were read, is no token of the earlier reading.
        before = (
            not token[-2:-1].isspace()
            if token.startswith(b"</")
            else len(token) - len(b"<w:br>") - token.startswith(b"<w:tab")
            <= _EARLIER_TAG_ATTRIBUTES
        )
        if not before and earlier is None:
            earlier = list(shown)
        if token.startswith(b"</"):
            if unmarked:
                unmarked -= 1
            elif opened:
                # ``</w:p>`` ends a Word paragraph, ``</a:p>`` a DrawingML one, ``</si>`` a
                # string. A run of this paragraph under any other prefix is not one of its own.
                own = token[2:4] if token[3:4] == b":" else b""
                first = opened.pop()
                other = [index for index, prefix in written[first:] if prefix != own]
                if other:
                    if earlier is None:
                        earlier = list(shown)
                    for index in other:
                        shown[index] = ""
                del written[first:]
            phonetic = False
        piece = "\t" if token.startswith(b"<w:tab") else "\n"
        shown.append(piece)
        if earlier is not None and before:
            earlier.append(piece)
    readings = ["".join(shown)]
    if earlier is not None:
        readings.append("".join(earlier))
    return readings, runs


# A Word text box, a tracked change, or an inline element readers take differently, after
# ``_office_prefixes`` has put WordprocessingML under ``w`` and markup compatibility under
# ``mc``. A move is a tracked change too: ``w:moveFrom`` is the text at its old place, read as
# a deletion is, and ``w:moveTo`` the text at its new place, read as an insertion is. The
# lookahead keeps ``w:delText``, ``w:delInstrText``, ``w:instrText``, ``w:rubyPr``, ``w:rtl``,
# and the empty ``w:moveFromRangeStart`` markers out: those are text, field instructions,
# properties, or bookmarks, not the region that contains them. The local name is group 2 for
# a Word element and group 3 for a markup-compatibility one (``_region_name``).
_WORD_REGION_TAG = re.compile(
    rb"<(/?)(?:w:(txbxContent|del|ins|moveFrom|moveTo|fldSimple|bdo|dir|customXml|ruby|rt)"
    rb"|mc:(AlternateContent|Choice|Fallback))(?=[\s/>])[^<>]*+>"
)
_WORD_REGION_PRESENT = re.compile(rb"<w:(?:txbxContent|del|ins|moveFrom|moveTo)(?=[\s/>])")
# What the accepted body and the original body leave out. Text a change moved is read at its
# new place in the first and at its old place in the second.
_ACCEPTED_DROP = frozenset({b"txbxContent", b"del", b"moveFrom"})
_ORIGINAL_DROP = frozenset({b"txbxContent", b"ins", b"moveTo"})
_TRACKED = frozenset({b"del", b"ins", b"moveFrom", b"moveTo"})
# Inline content that LibreOffice 24.2 and pandoc 3.1.3 read differently from the interleaved
# reading. Each reader takes one branch of ``mc:AlternateContent``: LibreOffice the first
# ``mc:Choice`` whose namespace it knows and otherwise ``mc:Fallback``. Both show a ruby base
# without its annotation (``w:rt``). pandoc leaves out the whole of ``mc:AlternateContent``, a
# simple field's result (``w:fldSimple``), ``w:bdo``, ``w:dir``, ``w:customXml``, and
# ``w:ruby``, and shows math text (``m:t``), which the run join does not read.
_CHOICE_DROP = frozenset({b"Fallback", b"rt"})
_FALLBACK_DROP = frozenset({b"Choice", b"rt"})
_PANDOC_DROP = frozenset({b"AlternateContent", b"fldSimple", b"bdo", b"dir", b"customXml", b"ruby"})
_WORD_INLINE_PRESENT = re.compile(
    rb"<(?:w:(?:fldSimple|bdo|dir|customXml|ruby)|mc:AlternateContent|m:t)(?=[\s/>])"
)
# Stands where a text box or a tracked change was removed, so a paragraph that held only that
# region can be told from a paragraph that was empty. ``_joined_runs`` does not read it.
_STRIPPED_MARK = b"<w:stripped/>"
# Paragraph bounds, text-run start tags, and the removal marker. Each alternative is one tag, so
# a part of unclosed paragraphs is read once. A search that ran to the next ``</w:p>`` retried
# from every unclosed ``<w:p>`` and was quadratic.
_WORD_PARA_MARK = re.compile(
    rb"<w:stripped/>|</w:p(?=[\s>])[^<>]*+>|<w:p(?=[\s/>])[^<>]*+>"
    rb"|<w:(?:br|cr)(?=[\s/>])[^<>]*+>|<(?:w|a):t(?=[\s/>])[^<>]*+>"
)
# A text element with something other than white space, or the same in deleted text. A region
# that has neither adds no reading, so it is not copied. Possessive, and the text byte is
# required, so an empty tag or ``w:txbxContent`` is not text.
_REGION_TEXT = re.compile(
    rb"<(?:(?:w|a):)?t(?:\s[^<>]*+)?>\s*+[^<\s]|<w:delText(?:\s[^<>]*+)?>\s*+[^<\s]"
)
# The bytes-object header and the list slot. Charged with the copied bytes as the region
# closes, before the copy, so the copy counts toward the shared extraction budget.
_REGION_OVERHEAD = 64


def _region_name(match: re.Match[bytes]) -> bytes:
    """The local name of a ``_WORD_REGION_TAG`` match."""
    return match.group(2) or match.group(3)


def _strip_word_regions(
    data: bytes, drop: frozenset[bytes], budget: Budget, *, text_only: bool = False
) -> bytes:
    """``data`` with each whole element in ``drop`` replaced by an empty marker.

    A closer matches only the region it names, so ``</w:ins>`` does not end an unclosed text
    box. A region that never closes is left in place from its start tag, and the tail of the
    part stays. Closed regions earlier in the part are still removed. With ``text_only``, a
    region that holds no text is left in place, so a picture's ``mc:Choice`` does not take the
    paragraph it stood in with it.
    """
    if not any(name in data for name in drop):
        return data
    output = bytearray()
    position = 0
    stack: list[bytes] = []
    open_at = 0
    removed = False
    for count, match in enumerate(_WORD_REGION_TAG.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        name = _region_name(match)
        if name not in drop:
            continue
        closing = bool(match.group(1))
        empty = match.group().endswith(b"/>")
        if not stack and not closing:
            if empty:
                if not text_only:
                    output += data[position : match.start()] + _STRIPPED_MARK
                    position = match.end()
                    removed = True
                continue
            open_at = match.start()
            stack.append(name)
            continue
        if not stack or empty or (closing and stack[-1] != name):
            continue
        if closing:
            stack.pop()
            if not stack and not (
                text_only and _REGION_TEXT.search(data, open_at, match.start()) is None
            ):
                output += data[position:open_at] + _STRIPPED_MARK
                position = match.end()
                removed = True
        elif len(stack) >= _MAX_PARAGRAPH_NESTING:
            raise ContentLimit("ooxml region nesting exceeds 64")
        else:
            stack.append(name)
    if not removed:
        return data
    output += data[position:]
    return bytes(output)


@dataclass
class _WordParagraph:
    """One open Word paragraph while removed regions are being dropped."""

    start: int
    seen: bool = False
    marked: bool = False
    broke: bool = False


def _drop_stripped_paragraphs(data: bytes, budget: Budget) -> bytes:
    """Drop a paragraph whose only content was a removed text box or tracked change.

    The paragraph would otherwise be a blank line between the paragraphs around it, and a
    sentence split by a text box of its own would stay split. A paragraph that also holds a
    run keeps that run. A paragraph that holds a break keeps that break, so two line breaks
    around a text box stay a blank line. An empty paragraph that never held a removed region
    stays, so a blank line someone wrote is still a blank line. Each tag updates only the
    innermost open paragraph; a child tells its parent when it closes. Nesting past 64 is
    left in place, as ``_joined_runs`` leaves it.
    """
    if _STRIPPED_MARK not in data:
        return data
    if b"<w:p" not in data:
        return data.replace(_STRIPPED_MARK, b"")
    drops: list[tuple[int, int]] = []
    stack: list[_WordParagraph] = []
    overflow = 0
    for count, match in enumerate(_WORD_PARA_MARK.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        token = match.group()
        if token.startswith(b"</w:p"):
            if overflow:
                overflow -= 1
                continue
            if not stack:
                continue
            closed = stack.pop()
            if stack:
                parent = stack[-1]
                parent.seen = parent.seen or closed.seen
                parent.marked = parent.marked or closed.marked
                parent.broke = parent.broke or closed.broke
            if closed.marked and not closed.seen and not closed.broke:
                drops.append((closed.start, match.end()))
            continue
        if token.startswith(b"<w:p"):
            if token.endswith(b"/>"):
                continue
            if len(stack) >= _MAX_PARAGRAPH_NESTING:
                overflow += 1
            else:
                stack.append(_WordParagraph(match.start()))
            continue
        if not stack:
            continue
        current = stack[-1]
        if token == _STRIPPED_MARK:
            current.marked = True
        elif token.startswith((b"<w:br", b"<w:cr")):
            current.broke = True
        else:
            current.seen = True
    if not drops:
        return data.replace(_STRIPPED_MARK, b"")
    output = bytearray()
    cursor = 0
    for start, end in sorted(drops):
        if start < cursor:
            continue
        output += data[cursor:start]
        cursor = end
    output += data[cursor:]
    return bytes(output).replace(_STRIPPED_MARK, b"")


def _deltext_as_run(data: bytes) -> bytes:
    """Deleted text as an ordinary ``w:t`` run.

    Word writes the text of a deletion in ``w:delText``, which the run join does not read.
    Renaming the element is local to the reading being built; the part's own bytes are scanned
    as they are.
    """
    if b"w:delText" not in data:
        return data
    return data.replace(b"<w:delText", b"<w:t").replace(b"</w:delText", b"</w:t")


def _emit_joined(data: bytes, budget: Budget) -> list[str]:
    """The readings ``_joined_runs`` gives for ``data`` when it holds two or more runs."""
    texts, runs = _joined_runs(data, budget)
    if runs < 2:
        return []
    return [text for text in texts if text.strip()]


def _without_nested_regions(data: bytes, spans: list[tuple[int, int]]) -> list[bytes]:
    """Each span with the spans inside it removed.

    The copies then add up to the bytes of the outermost spans, not to one copy of every
    ancestor. A nested text box stays a chunk of its own.
    """
    if len(spans) < 2:
        return [data[start:end] for start, end in spans]
    children: list[list[int]] = [[] for _ in spans]
    active: list[int] = []
    order = sorted(range(len(spans)), key=lambda index: (spans[index][0], -spans[index][1]))
    for index in order:
        start, _end = spans[index]
        while active and spans[active[-1]][1] <= start:
            active.pop()
        if active:
            children[active[-1]].append(index)
        active.append(index)
    chunks: list[bytes] = []
    for index, (start, end) in enumerate(spans):
        parts: list[bytes] = []
        cursor = start
        for child in children[index]:
            child_start, child_end = spans[child]
            if cursor <= child_start and child_end <= end:
                parts.append(data[cursor:child_start])
                cursor = child_end
        parts.append(data[cursor:end])
        chunks.append(b"".join(parts))
    return chunks


def _regions(data: bytes, names: frozenset[bytes], budget: Budget, *, nested: bool) -> list[bytes]:
    """The inner bytes of each element in ``names``.

    A closer matches only the region it names. Nested elements are included when ``nested``
    is set, with each ancestor's nested elements removed so the copies stay within the part.
    Otherwise only the outermost of each run of regions is included. An unclosed region is
    not returned, so its text stays with the part reading that still holds it. A region
    with no text is not copied. Each region that is copied is charged, bytes plus a small
    overhead, to ``budget`` as it closes and before the copy. Nesting past 64 makes the
    scan incomplete.
    """
    spans: list[tuple[int, int]] = []
    stack: list[tuple[bytes, int]] = []
    for count, match in enumerate(_WORD_REGION_TAG.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        name = _region_name(match)
        if name not in names or match.group().endswith(b"/>"):
            continue
        if match.group(1):
            if not stack or stack[-1][0] != name:
                continue
            _, start = stack.pop()
            end = match.start()
            if (not nested and stack) or _REGION_TEXT.search(data, start, end) is None:
                continue
            budget.expanded += (end - start) + _REGION_OVERHEAD
            if budget.expanded > MAX_EXTRACT_BYTES:
                raise ContentLimit("extracted size exceeds 500MB")
            spans.append((start, end))
        elif len(stack) >= _MAX_PARAGRAPH_NESTING:
            raise ContentLimit("ooxml region nesting exceeds 64")
        else:
            stack.append((name, match.end()))
    if not nested:
        return [data[start:end] for start, end in spans]
    return _without_nested_regions(data, spans)


def _region_view(chunks: list[bytes], budget: Budget) -> str | None:
    """One reading of ``chunks``, with a blank line between them so two regions do not join."""
    pieces: list[str] = []
    runs = 0
    for chunk in chunks:
        texts, count = _joined_runs(chunk, budget)
        runs += count
        if texts and texts[0].strip():
            pieces.append(texts[0].strip())
    if runs < 2 or not pieces:
        return None
    return "\n\n".join(pieces) + "\n"


def _word_separated_views(data: bytes, budget: Budget) -> list[str]:
    """Further readings of a Word part that holds a text box or a tracked change.

    The reading ``_joined_runs`` gives is kept: it is the text in document order, which is
    what a reader shows when it takes a text box or a revision inline. These are the other
    readings, each scanned on its own, and only when the text differs.

    The accepted body leaves out ``w:txbxContent``, ``w:del``, and ``w:moveFrom``, so two runs
    a text box, a deletion, or text moved away sits between are one sentence. The original
    body leaves out ``w:txbxContent``, ``w:ins``, and ``w:moveTo`` and reads ``w:delText``, so
    a sentence an insertion or text moved in sits between is one sentence again and a deletion
    is not dropped. The part is also read with ``w:delText`` left where
    it stands, including inside a text box, so a sentence split between the body and a
    deletion is one sentence. Each text box, nested ones included, is read both of the body
    ways, and a box nested in another is not left inside it. Each ``w:del``, ``w:ins``,
    ``w:moveFrom``, and ``w:moveTo`` is also read on its own, with a blank line between
    regions. A part whose regions hold no text is left to the interleaved reading, because
    these readings would be empty.
    """
    if _WORD_REGION_PRESENT.search(data) is None or _REGION_TEXT.search(data) is None:
        return []
    found: list[str] = []

    def add(texts: list[str]) -> None:
        for text in texts:
            if text not in found:
                found.append(text)

    def prepare(blob: bytes, drop: frozenset[bytes]) -> bytes:
        return _drop_stripped_paragraphs(_strip_word_regions(blob, drop, budget), budget)

    boxes = _regions(data, frozenset({b"txbxContent"}), budget, nested=True)
    add(_emit_joined(prepare(data, _ACCEPTED_DROP), budget))
    add(_emit_joined(prepare(_deltext_as_run(data), _ORIGINAL_DROP), budget))
    # Deletions shown where they stand, text boxes included. A deletion inside a box stays
    # with the runs around it.
    if b"w:delText" in data:
        add(_emit_joined(_deltext_as_run(data), budget))
    for drop, rename in ((_ACCEPTED_DROP, False), (_ORIGINAL_DROP, True)):
        chunks = [prepare(_deltext_as_run(box) if rename else box, drop) for box in boxes]
        view = _region_view(chunks, budget)
        if view is not None:
            add([view])
    tracked = _region_view(
        [_deltext_as_run(region) for region in _regions(data, _TRACKED, budget, nested=False)],
        budget,
    )
    if tracked is not None:
        add([tracked])
    return found


def _math_as_run(data: bytes) -> bytes:
    """Math text as an ordinary ``w:t`` run, local to the reading being built, as
    ``_deltext_as_run`` does for deleted text."""
    if b"<m:t" not in data:
        return data
    return re.sub(rb"<(/?)m:t(?=[\s/>])", rb"<\1w:t", data)


def _word_inline_views(data: bytes, budget: Budget) -> list[str]:
    """Readings of a Word part whose inline content LibreOffice and pandoc take differently.

    The interleaved reading holds both branches of ``mc:AlternateContent``, a ruby annotation
    beside its base, and the text of ``w:fldSimple``, ``w:bdo``, ``w:dir``, and
    ``w:customXml``, and leaves out math. These readings are what each reader shows instead:
    the ``mc:Choice`` branch and the ``mc:Fallback`` branch, each without ruby annotations, and
    pandoc's, which leaves out the elements in ``_PANDOC_DROP`` and reads math text. A region
    with no text is left in place, so a part whose regions hold none adds no reading. Tracked
    changes and text boxes are read as the interleaved reading reads them; the readings of
    ``_word_separated_views`` are not combined with these.
    """
    if _WORD_INLINE_PRESENT.search(data) is None:
        return []
    found: list[str] = []
    for blob, drop in (
        (data, _CHOICE_DROP),
        (data, _FALLBACK_DROP),
        (_math_as_run(data), _PANDOC_DROP),
    ):
        stripped = _strip_word_regions(blob, drop, budget, text_only=True)
        if stripped is data:
            continue
        for text in _emit_joined(_drop_stripped_paragraphs(stripped, budget), budget):
            if text not in found:
                found.append(text)
    return found


def ooxml_text_views(name: str, data: bytes, budget: Budget) -> Iterator[tuple[str, bytes]]:
    """Join the text runs of a Word, Excel, or PowerPoint XML part into an ``ooxml-text`` view.

    Only the parts a reader sees are joined (document body, headers, footers, notes, comments,
    shared strings, slides, and the layout, master, diagram, chart, and drawing parts a
    renderer draws from), each known by its name or by its root element (``_office_part``).
    Runs are elements of the Office namespaces under any prefix (``_office_prefixes``). Runs
    inside one paragraph are joined without a separator, paragraphs end with a newline, breaks
    and tabs become whitespace, and XML entities are decoded. No XML parser runs; ``plain_xml``
    first removes what one would (comments, CDATA wrappers, the part's own internal entities),
    and nothing external is read. A part with fewer than two runs is left to the raw and
    HTML-unescaped views of the member itself.

    Nearly every part has one reading and so one view. A part that readers take differently
    (``_joined_runs``), or whose prefixes had to be resolved (``_office_readings``), gives one
    view for each distinct reading, all named ``ooxml-text``. A Word part with a text box or a
    tracked change adds the readings ``_word_separated_views`` gives, and one with inline
    content readers take differently those ``_word_inline_views`` gives, each under the same
    name.
    """
    part = _office_part(name, data, budget)
    if not _TEXT_ROLES.intersection(part.roles) or not _holds_markup(_part_text(part)):
        return
    readings = _office_readings(part, budget)
    views: list[str] = []
    for reading in (readings.resolved, readings.written):
        if reading is not None:
            texts, runs = _joined_runs(reading, budget)
            if runs >= 2:
                views += [lines for lines in texts if lines not in views]
            for lines in _word_separated_views(reading, budget) + _word_inline_views(
                reading, budget
            ):
                if lines not in views:
                    views.append(lines)
    for lines in views:
        yield from _with_folded("ooxml-text", lines, budget)


# Cell/comment boundaries, phonetic runs, paragraph breaks, and text runs (prefix and text), in
# order. Attributes are possessive and stop at the next tag, however long they are.
_CELL_TOKEN = re.compile(
    rb"<(/?)(?:[A-Za-z][\w.-]{0,32}+:)?(is|rPh|comment|cm|p|br)\b[^<>]*+>"
    rb"|<(?:([A-Za-z][\w.-]{0,32}+):)?t(?:\s[^<>]*+)?>([^<]*+)"
    rb"</(?:[A-Za-z][\w.-]{0,32}+:)?t\s*+>"
)
# The prefixes of a text run in a cell or a comment once ``_office_prefixes`` has resolved
# them: SpreadsheetML, DrawingML in a PowerPoint comment, and ``x`` as it is spelled.
_CELL_TEXT_PREFIXES = frozenset({None, b"a", b"x"})
# About 70 microseconds a piece, so the cap stays well inside the 30 s scan deadline.
MAX_TEXT_PIECES = 100_000


def _more_pieces(pieces: list[str], further: list[str]) -> list[str]:
    """``pieces``, then each of ``further`` that is not among them: a second reading of a part
    adds only what the first did not give."""
    if not pieces or not further:
        return pieces or further
    seen = set(pieces)
    pieces += [piece for piece in dict.fromkeys(further) if piece not in seen]
    if len(pieces) > MAX_TEXT_PIECES:
        raise ContentLimit("text pieces exceed 100000")
    return pieces


def _each_reading(
    readings: _OfficeReadings, read: Callable[[bytes, bool], tuple[list[str], bool]]
) -> list[str]:
    """The pieces ``read`` finds in every reading of a part, in the order found.

    ``read`` takes one reading and whether to read it as it was read before the tag spellings
    were widened, and says whether it met a tag that is read differently now. The part as
    written is read last, and once more that earlier way when it holds such a tag, so every
    piece these readers gave before is still given. It is left out when it differs from the
    resolved part only in ``x:`` for no prefix: these readers take both for SpreadsheetML, so
    it would give the same pieces at the cost of a second pass over a large workbook.
    """
    texts = [readings.resolved]
    if readings.written is not None and not readings.moved_from_x_only:
        texts.append(readings.written)
    pieces: list[str] = []
    respelled = False
    for text in texts:
        found, respelled = read(text, False)
        pieces = _more_pieces(pieces, found)
    if respelled:
        pieces = _more_pieces(pieces, read(texts[-1], True)[0])
    return pieces


def _pieces_each_way(part: _OfficePart, budget: Budget, elements: Iterable[bytes]) -> list[str]:
    """The pieces of every reading of a part, for each boundary element in turn."""
    readings = _office_readings(part, budget)
    pieces: list[str] = []
    for element in elements:

        def read(text: bytes, earlier: bool, element: bytes = element) -> tuple[list[str], bool]:
            return _ooxml_pieces(text, budget, element, earlier)

        pieces = _more_pieces(pieces, _each_reading(readings, read))
    return pieces


def ooxml_cell_texts(name: str, data: bytes, budget: Budget) -> list[str]:
    """The text of each worksheet inline-string cell that is split across two or more runs,
    and of each cell value that a comment, CDATA, or an entity split.

    A cell whose text sits in one run is contiguous in the part's raw bytes already. Each cell is
    its own piece, so text from two cells is never joined into one phrase. Phonetic runs (rPh,
    the furigana a Japanese cell carries) are not part of the shown text. One linear pass over
    the tags; no XML parser runs and no entity is expanded beyond the predefined and numeric
    ones.
    """
    part = _office_part(name, data, budget)
    if "sheet" not in part.roles:
        return []
    data = _part_text(part)
    # A cell's value split by a comment, CDATA, or an entity is one string to openpyxl,
    # pandas, and LibreOffice. Only ``plain_xml`` joins it, and no office suite writes one.
    values = (
        _each_reading(_office_readings(part, budget), lambda text, _: _split_values(text, budget))
        if b"<!" in data or data.find(b"<?", 1) >= 0
        else []
    )
    # An inline string is an ``is`` element. The cell type that announces it (t="inlineStr")
    # can be written with a character reference, so the element itself is looked for; and
    # the element can come from the part's own entity, which only ``plain_xml`` writes out.
    if (
        b"<is" not in data
        and b":is" not in data
        and b"inlineStr" not in data
        and b"<!ENTITY" not in data
    ):
        return values
    return _more_pieces(_pieces_each_way(part, budget, (b"is",)), values)


# A worksheet's page header or footer (ECMA-376 Part 1, 18.3.1.36 to 18.3.1.40) once
# ``_office_prefixes`` has put SpreadsheetML under no prefix or ``x``.
_HEADER_FOOTER = re.compile(
    rb"<(?:x:)?((?:odd|even|first)(?:Header|Footer))(?:\s[^<>]*+)?>([^<]*+)</(?:x:)?\1\s*+>"
)
# One ampersand code as LibreOffice prints it, letters in either case: ``&&`` is an ampersand;
# ``&L``, ``&C``, and ``&R`` start the left, centre, and right section; a field (page, pages,
# date, time, path, file, sheet) prints a value; a font (``&"Arial,Bold"``, to the closing
# quote or the end), a size (digits), a colour (``&K`` with six hex digits or a theme colour),
# and any other character after ``&`` are taken out and print nothing.
_HEADER_CODE = re.compile(
    r'&(?:(&)|([LCRlcr])|([PNDTZFApndtzfa])|"[^"]*+"?|[0-9]++|[Kk](?:[0-9A-Fa-f]{6}|[0-9]{2}[-+][0-9]{3})?|.)?',
    re.DOTALL,
)
# What a field prints stands in its place: something, and no space, so it parts no words and
# joins none.
_HEADER_FIELD = "\ufffc"


def ooxml_header_texts(name: str, data: bytes, budget: Budget) -> list[str]:
    """The text of each section of a worksheet's page headers and footers, one piece each.

    A code glues a section's text to it (``&CIgnore``) and a formatting code can sit inside a
    word (``pre&Bvious``); LibreOffice and openpyxl print the words without them. A section
    switched to twice is one section, as LibreOffice prints it, and two sections are never
    joined. A header that holds no ``&`` is in the raw bytes already.
    """
    part = _office_part(name, data, budget)
    if "sheet" not in part.roles:
        return []
    text = _part_text(part)
    if b"Header" not in text and b"Footer" not in text:
        return []
    readings = _office_readings(part, budget)

    def read(reading: bytes, _: bool) -> tuple[list[str], bool]:
        found: list[str] = []
        for count, match in enumerate(_HEADER_FOOTER.finditer(reading)):
            if count % 4096 == 0:
                budget.check()
            value = xml_text(match.group(2))[0]
            if b"&" not in value:
                continue
            sections: dict[str, list[str]] = {"c": [], "l": [], "r": []}
            current = sections["c"]
            source = unescape_html(value.decode("utf-8", "replace"), budget)
            position = 0
            for code in _HEADER_CODE.finditer(source):
                current.append(source[position : code.start()])
                position = code.end()
                if code.group(1):
                    current.append("&")
                elif code.group(2):
                    current = sections[code.group(2).lower()]
                elif code.group(3):
                    current.append(_HEADER_FIELD)
            current.append(source[position:])
            for section in sections.values():
                piece = "".join(section)
                if piece.strip():
                    if len(found) >= MAX_TEXT_PIECES:
                        raise ContentLimit("text pieces exceed 100000")
                    found.append(piece)
        return found, False

    return _each_reading(readings, read)


# A cell's value element once ``_office_prefixes`` has put SpreadsheetML under no prefix or
# ``x``. Its text runs to the next tag, as ``plain_xml`` leaves no markup inside one.
_CELL_VALUE = re.compile(rb"<(?:x:)?v(?:\s[^<>]*+)?>([^<]*+)</(?:x:)?v\s*+>")


def _split_values(data: bytes, budget: Budget) -> tuple[list[str], bool]:
    """The text of each cell value (``<v>``, a formula's cached string or any other) that
    markup split, one piece each. A value written whole is in the raw bytes already."""
    pieces: list[str] = []
    for count, match in enumerate(_CELL_VALUE.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        text, split = xml_text(match.group(1))
        if split:
            if len(pieces) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            pieces.append(unescape_html(text.decode("utf-8", "replace"), budget))
    return pieces, False


def ooxml_comment_texts(name: str, data: bytes, budget: Budget) -> list[str]:
    """Join rich-text runs within each Excel or modern PowerPoint comment, never across comments."""
    part = _office_part(name, data, budget)
    elements = [_COMMENT_ELEMENT[role] for role in part.roles if role in _COMMENT_ELEMENT]
    if not elements:
        return []
    return _pieces_each_way(part, budget, elements)


# A whole text element (``<w:t>``, ``<a:t>``, ``<t>``: its prefix and text), or one other tag
# (closing slash, prefix, local name, and bounded attributes). Every quantifier is possessive
# and stops at the next "<" or ">", so a tag that never closes costs one attempt that ends
# where the next begins; text outside a text element is skipped by the regex engine. A text
# tag's attributes are not read and so not bounded, and its end tag may hold white space, as
# in ``_OOXML_TOKEN``. Any other tag's attributes are parsed, and stay within 4,096 bytes.
_XML_TOKEN = re.compile(
    rb"<!--.*?(?:-->|\Z)|"
    rb"<(?:([A-Za-z][\w.-]{0,32}+):)?t(?:\s[^<>]*+)?>([^<]*+)</(?:[A-Za-z][\w.-]{0,32}+:)?t\s*+>"
    rb"|<(/?)(?:([A-Za-z][\w.-]{0,32}+):)?([A-Za-z][\w.-]{0,64}+)([^<>]{0,4096}+)>",
    re.DOTALL,
)
# The text-element prefix each family reads: Word's own runs, DrawingML runs, SpreadsheetML.
# ``_office_prefixes`` has put every element of those namespaces under these prefixes.
_TEXT_PREFIXES = {b"w": (b"w",), b"a": (b"a",), b"x": (b"", b"x")}
_XML_ATTRIBUTE = re.compile(
    rb"""([\w.-]{1,32}+:)?([\w.-]{1,64}+)\s*+=\s*+(?:"([^"]{0,256}+)"|'([^']{0,256}+)')"""
)
_OFF = frozenset({b"0", b"false", b"off"})
# Word shading values that leave the background as it was.
_NO_PATTERN = frozenset({b"", b"clear", b"nil"})
# Shapes whose non-visual properties can carry hidden="1": every text frame inside one is hidden.
_PPT_SHAPES = frozenset({b"sp", b"grpSp", b"graphicFrame", b"cxnSp", b"pic", b"contentPart"})
# Substrings of every element or attribute name that can hide text: (spec)Vanish, webHidden,
# sz, color, hidden, and show.
_HIDING_NAMES = (b"anish", b"webHidden", b"sz", b"color", b"hidden", b"show")
# The run properties that can hide text or show white text; every other one is skipped unread.
_RUN_PROPERTIES = frozenset(
    {b"vanish", b"specVanish", b"webHidden", b"sz", b"color", b"shd", b"highlight"}
)
# Where a hidden piece ends regardless of what follows: a table cell, a text box or shape's text
# body, a shared or inline string, and a comment. Paragraph ends inside these join with a newline.
_HIDDEN_FRAME_ENDS = frozenset({b"tc", b"txbxContent", b"txBody", b"si", b"is", b"comment", b"cm"})


def _near_white(value: bytes | None) -> bool:
    """True for an RGB or ARGB hex colour whose every channel is at least 0xF0."""
    if value is None or len(value) not in (6, 8):
        return False
    try:
        channels = bytes.fromhex(value[-6:].decode("ascii"))
    except ValueError:
        return False
    return min(channels) >= 0xF0


def _int_value(value: bytes | None) -> int | None:
    if value is None or not value.isdigit() or len(value) > 9:
        return None
    return int(value)


@dataclass
class _Run:
    """The explicit properties of one OOXML text run that decide whether it is shown."""

    hidden: bool = False
    white: bool = False
    shaded: bool = False


def ooxml_hidden_texts(name: str, data: bytes, budget: Budget) -> list[str]:
    """The text of runs a reader does not show, one piece per stretch of hidden runs.

    Read from a run's own properties, a shape's, or a slide's: Word ``w:vanish``,
    ``w:specVanish``, and ``w:webHidden``, a ``w:sz`` of 1 pt or less, and a near-white
    ``w:color`` unless the run, paragraph, table cell, table, or page is shaded; DrawingML text
    of 1 pt or less (``a:rPr sz`` up to 100), every text frame of a PowerPoint shape or group
    marked ``hidden="1"``, and every frame of a slide with ``show="0"``; SpreadsheetML rich-text
    runs of 1 pt or less or in near-white (an RGB value, or theme colour 0, which Excel maps to
    the light background). A tracked change's earlier properties (``w:rPrChange``) and a
    paragraph mark's properties do not count. Styles, list styles, layouts, masters, cell
    formats, and hidden sheets, rows, and columns live in other parts and are not resolved.

    A piece ends at the next shown text that is not whitespace, at a table cell, text box,
    shape, string, or comment end, and at the end of the part; paragraph ends inside it are a
    newline. So hidden text on both sides of a shown word is never joined. A DrawingML line
    break inside a piece is a newline, and the piece is also given with its lines joined, as
    this reader gave it before the break was read. One linear pass over bounded tags; no XML
    parser runs and no entity is expanded beyond the predefined and numeric ones.

    The vocabulary read (Word, DrawingML, or SpreadsheetML) follows from what the part is
    (``_office_part``), not from the folder it is stored in, and elements are taken by their
    namespace under any prefix (``_office_prefixes``).
    """
    part = _office_part(name, data, budget)
    families = dict.fromkeys(_HIDDEN_FAMILY[role] for role in part.roles if role in _HIDDEN_FAMILY)
    if not families:
        return []
    data = _part_text(part)
    if not _holds_markup(data):
        return []
    # Every signal below needs one of these names in the part; without any, nothing is hidden.
    if not any(name in data for name in _HIDING_NAMES):
        return []
    readings = _office_readings(part, budget)
    pieces: list[str] = []
    for family in families:

        def read(text: bytes, earlier: bool, family: bytes = family) -> tuple[list[str], bool]:
            return _hidden_pieces(text, family, budget, earlier)

        pieces = _more_pieces(pieces, _each_reading(readings, read))
    return pieces


def _hidden_pieces(
    data: bytes, family: bytes, budget: Budget, earlier: bool = False
) -> tuple[list[str], bool]:
    """The hidden pieces of one reading of a part, in one vocabulary, and whether the part
    holds a text element spelled as this reader did not match it before (white space in its
    end tag, or long attributes). With ``earlier`` such an element is stepped over, as it
    was: hidden words on both sides of one are then one piece again."""
    pieces: list[str] = []
    respelled = False
    current: list[str] = []
    # Where ``current`` holds a DrawingML line break.
    drawn_breaks: list[int] = []
    hidden_chars = False
    runs: list[_Run] = []
    paragraphs: list[bool] = []
    containers: list[bool] = []
    shapes: list[bool] = []
    part_hidden = False
    page_shaded = False
    rpr = ppr = tcpr = tblpr = change = phonetic = 0

    def flush() -> None:
        nonlocal hidden_chars
        if hidden_chars:
            if len(pieces) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            pieces.append("".join(current).strip())
            if drawn_breaks:
                # The same piece as it was read before a DrawingML break was a new line.
                for index in drawn_breaks:
                    current[index] = ""
                joined = "".join(current).strip()
                if joined != pieces[-1]:
                    pieces.append(joined)
        current.clear()
        drawn_breaks.clear()
        hidden_chars = False

    def attributes(raw: bytes) -> dict[bytes, bytes]:
        found: dict[bytes, bytes] = {}
        for match in _XML_ATTRIBUTE.finditer(raw):
            value = match.group(3) if match.group(3) is not None else match.group(4)
            found.setdefault(match.group(2), value or b"")
        return found

    def run_property(local: bytes, raw: bytes, run: _Run) -> None:
        if local not in _RUN_PROPERTIES:
            return
        values = attributes(raw)
        if family == b"w":
            if local in (b"vanish", b"specVanish", b"webHidden"):
                run.hidden = run.hidden or values.get(b"val", b"1").lower() not in _OFF
            elif local == b"sz":
                size = _int_value(values.get(b"val"))
                run.hidden = run.hidden or (size is not None and size <= 2)
            elif local == b"color":
                run.white = _near_white(values.get(b"val"))
            elif local == b"shd":
                run.shaded = run.shaded or _shaded(values)
            elif local == b"highlight":
                run.shaded = run.shaded or values.get(b"val", b"none") not in (b"none", b"white")
        elif family == b"x":
            if local == b"sz":
                size = _int_value(values.get(b"val", b"").split(b".")[0])
                run.hidden = run.hidden or (size is not None and size <= 1)
            elif local == b"color":
                theme = values.get(b"theme")
                tint = values.get(b"tint", b"0")
                light = theme == b"0" and not tint.startswith(b"-")
                run.white = _near_white(values.get(b"rgb")) or light

    text_prefixes = _TEXT_PREFIXES[family]
    for count, match in enumerate(_XML_TOKEN.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        text = match.group(2)
        if text is not None:
            name_end = match.end(1) + 2 if match.group(1) else match.start() + 2
            if not _text_tag_as_before(match, name_end, match.start(2)):
                respelled = True
                if earlier:
                    continue
            if phonetic or change or (match.group(1) or b"") not in text_prefixes:
                continue
            piece = unescape_html(xml_text(text)[0].decode("utf-8", errors="replace"), budget)
            run = runs[-1] if runs else _Run()
            hidden = (
                part_hidden
                or (shapes and shapes[-1])
                or run.hidden
                or (
                    run.white
                    and not (
                        run.shaded
                        or (paragraphs and paragraphs[-1])
                        or (containers and containers[-1])
                    )
                    and not page_shaded
                )
            )
            if hidden:
                current.append(piece)
                hidden_chars = hidden_chars or bool(piece.strip())
            elif piece.strip():
                flush()
            elif hidden_chars:
                current.append(piece)
            continue
        closing = bool(match.group(3))
        prefix = match.group(4) or b""
        local = match.group(5)
        if local is None:
            continue  # XML comments do not change the document's formatting state.
        raw = match.group(6)
        empty = raw.endswith(b"/")
        if family == b"x" and prefix not in (b"", b"x"):
            continue
        if family in (b"w", b"a") and prefix not in (family, b"p", b"wp", b"p188", b"p15"):
            continue
        if local.endswith(b"PrChange") and not empty:
            change += -1 if closing else 1
            change = max(change, 0)
            continue
        if change or local == b"t":
            # An empty or unclosed text element holds no text this reader takes.
            continue
        if closing:
            if local in (b"r", b"fld") and runs:
                runs.pop()
            elif local == b"rPr":
                rpr = max(rpr - 1, 0)
            elif local == b"pPr":
                ppr = max(ppr - 1, 0)
            elif local == b"tcPr":
                tcpr = max(tcpr - 1, 0)
            elif local == b"tblPr":
                tblpr = max(tblpr - 1, 0)
            elif local == b"rPh":
                phonetic = max(phonetic - 1, 0)
            elif local == b"p" and prefix in (b"w", b"a"):
                if paragraphs:
                    paragraphs.pop()
                if hidden_chars:
                    current.append("\n")
            elif local in (b"tc", b"tbl") and prefix == b"w" and containers:
                containers.pop()
                if local == b"tc":
                    flush()
            elif local in _PPT_SHAPES and prefix == b"p" or local in (b"anchor", b"inline"):
                if shapes:
                    shapes.pop()
            if local in _HIDDEN_FRAME_ENDS:
                flush()
            continue
        if local in (b"r", b"fld") and prefix in (b"w", b"a", b"", b"x") and not empty:
            runs.append(_Run())
        elif local == b"rPr":
            if not empty:
                rpr += 1
            if family == b"a" and runs and not ppr:
                size = _int_value(attributes(raw).get(b"sz"))
                runs[-1].hidden = runs[-1].hidden or (size is not None and size <= 100)
        elif local == b"pPr" and not empty:
            ppr += 1
        elif local == b"tcPr" and not empty:
            tcpr += 1
        elif local == b"tblPr" and not empty:
            tblpr += 1
        elif local == b"rPh" and not empty:
            phonetic += 1
        elif local == b"p" and prefix in (b"w", b"a") and not empty:
            paragraphs.append(False)
        elif local in (b"tc", b"tbl") and prefix == b"w" and not empty:
            containers.append(bool(containers and containers[-1]))
        elif (local in _PPT_SHAPES and prefix == b"p" or local in (b"anchor", b"inline")) and (
            not empty
        ):
            shapes.append(bool(shapes and shapes[-1]))
        elif local in (b"cNvPr", b"docPr") and shapes:
            flag = attributes(raw).get(b"hidden", b"0").lower()
            shapes[-1] = shapes[-1] or flag in (b"1", b"true", b"on")
        elif local == b"sld" and prefix == b"p":
            part_hidden = attributes(raw).get(b"show", b"1").lower() in _OFF
        elif local == b"background" and prefix == b"w":
            color = attributes(raw).get(b"color")
            page_shaded = color is not None and color != b"auto" and not _near_white(color)
        elif local in (b"br", b"cr") and runs and not rpr:
            if hidden_chars:
                current.append("\n")
        elif local == b"br" and prefix == b"a" and family == b"a" and paragraphs and not rpr:
            # DrawingML writes a line break beside the runs of a paragraph, not inside one.
            if hidden_chars:
                drawn_breaks.append(len(current))
                current.append("\n")
        elif local == b"tab" and runs and not rpr and not ppr:
            if hidden_chars:
                current.append("\t")
        elif rpr and not ppr and runs:
            run_property(local, raw, runs[-1])
        elif local == b"shd" and family == b"w":
            shaded = _shaded(attributes(raw))
            if ppr and not rpr and paragraphs:
                paragraphs[-1] = paragraphs[-1] or shaded
            elif (tcpr or tblpr) and containers:
                containers[-1] = containers[-1] or shaded
    flush()
    return [piece for piece in pieces if piece], respelled


def _shaded(values: dict[bytes, bytes]) -> bool:
    """True when a Word ``w:shd`` paints a background that is not near-white."""
    fill = values.get(b"fill")
    if fill is not None and fill.lower() != b"auto" and not _near_white(fill):
        return True
    pattern = values.get(b"val", b"").lower()
    color = values.get(b"color", b"auto")
    return pattern not in _NO_PATTERN and not _near_white(color)


def _ooxml_pieces(
    data: bytes, budget: Budget, boundary: bytes, earlier: bool = False
) -> tuple[list[str], bool]:
    """The text of each ``boundary`` element (a cell's inline string, a comment) with two or
    more runs, and whether the part holds a tag this reader did not match before.

    A run under a prefix of some other vocabulary (``<q:t>`` in a worksheet) is no part of
    the cell to LibreOffice, and written between two words it would part them. The piece is
    given without such runs, and with them as well, which is how it was always read.

    A text element with white space in its end tag, and any tag here with more than 4,096
    bytes of attributes, used to be stepped over. With ``earlier`` they are again, and runs
    of another vocabulary are kept, which is the reading this function gave then.
    """
    cells: list[str] = []
    respelled = False
    runs: list[bytes] = []
    # Where ``runs`` holds a run of another vocabulary, and how many runs that accounts for.
    foreign: list[int] = []
    count_foreign = 0
    inside = phonetic = False
    count_runs = 0

    def piece(kept: Iterable[bytes]) -> None:
        if len(cells) >= MAX_TEXT_PIECES:
            raise ContentLimit("text pieces exceed 100000")
        cells.append("".join(unescape_html(run.decode("utf-8", "replace"), budget) for run in kept))

    for count, match in enumerate(_CELL_TOKEN.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        closing, tag, text = match.group(1), match.group(2), match.group(4)
        if text is None:
            before = match.end() - 1 - match.end(2) <= _EARLIER_TAG_ATTRIBUTES
        else:
            name_end = match.end(3) + 2 if match.group(3) else match.start() + 2
            before = _text_tag_as_before(match, name_end, match.start(4))
        if not before:
            respelled = True
            if earlier:
                continue
        if tag == b"rPh":
            phonetic = not closing and not match.group().endswith(b"/>")
        elif tag == boundary:
            if closing and inside:
                if foreign and not earlier and count_runs - count_foreign >= 2:
                    skipped = set(foreign)
                    piece(run for index, run in enumerate(runs) if index not in skipped)
                if count_runs >= 2:
                    piece(runs)
            inside = not closing and not match.group().endswith(b"/>")
            runs = []
            foreign = []
            count_runs = count_foreign = 0
            phonetic = False
        elif inside and (tag == b"p" and closing or tag == b"br"):
            runs.append(b"\n")
        elif inside and not phonetic and text is not None:
            text, joined = xml_text(text)
            if match.group(3) not in _CELL_TEXT_PREFIXES:
                foreign.append(len(runs))
                count_foreign += 2 if joined else 1
            runs.append(text)
            count_runs += 2 if joined else 1
    return cells, respelled


_HTML_OPENER = re.compile(r"<(?:!doctype\s+(?:html|svg)\b|html\b|svg\b)", re.I)
_HTML_SUFFIXES = frozenset({"html", "htm", "xhtml", "svg"})
# A comment opener, a tag (bounded, and never across another <), a declaration or processing
# instruction, a text run, a run of < that cannot open a tag with the text after it, or a lone <.
# A tag's attributes: a quoted value may hold < or >, as in title="<script>"; every quantifier is
# possessive, so a tag that does not close fails without backtracking.
_HTML_ATTRIBUTES = r"""(?:[^<>"'=]++|=\s*+"[^"]{0,4096}+"|=\s*+'[^']{0,4096}+'|[="']){0,4096}+"""
_HTML_TOKEN = re.compile(
    r"<!--|<(/?)([A-Za-z][A-Za-z0-9:-]{0,64})\b" + _HTML_ATTRIBUTES + r">|<[!?][^<>]{0,4096}>"
    r"|[^<]+|(?:<(?![A-Za-z/!?]))+[^<]*|<"
)
# The same tokens as the WHATWG tokenizer reads them, for a second reading of the text. A tag
# name runs to white space, a slash, or >, at any length and in any characters; an attribute may
# hold < and any length of value; a quoted value runs to its closing quote, and a tag that never
# closes runs to the end of the file, which hides the rest (eof-in-tag). </> is dropped, and </
# before anything but a letter, <!, and <? open a bogus comment that ends at the first >.
# Comments are ended in code (_html_comment). Possessive throughout, and each token ends
# at a fixed character or at the end, so the pass is linear.
_WHATWG_NAME = r"(?:=[^\t\n\f\r />=]*+|[^\t\n\f\r />=]++)"
_WHATWG_VALUE = r"""(?:"[^"]*+(?:"|\Z)|'[^']*+(?:'|\Z)|[^\t\n\f\r >]*+)"""
_WHATWG_ATTRIBUTES = (
    rf"(?:[\t\n\f\r /]++|{_WHATWG_NAME}(?:[\t\n\f\r ]*+=[\t\n\f\r ]*+{_WHATWG_VALUE})?)*+"
)
_WHATWG_TOKEN = re.compile(
    r"<!--|<(/?)([A-Za-z][^\t\n\f\r />]*+)" + _WHATWG_ATTRIBUTES + r"(?:>|\Z)"
    r"|</>|</[^A-Za-z>][^>]*+(?:>|\Z)|<[!?][^>]*+(?:>|\Z)|[^<]++|<"
)


# The strict pass keeps its literal boundary; the WHATWG pass also reads past --!>.
_HTML_COMMENT_END = "-->"
_WHATWG_COMMENT_END = re.compile(r"--!?>")
_HTML_CDATA_END = "]]>"
_HTML_READ_CHUNK = 64 * 1024


def _html_delimiter(
    text: str, position: int, delimiter: str | re.Pattern[str], budget: Budget
) -> tuple[int, int] | None:
    """Search forward in chunks, allowing a delimiter to straddle a chunk boundary."""
    while position < len(text):
        budget.check()
        stop = position + _HTML_READ_CHUNK
        if isinstance(delimiter, str):
            start = text.find(delimiter, position, stop + 3)
            if start >= 0:
                return start, start + len(delimiter)
        elif (match := delimiter.search(text, position, stop + 3)) is not None:
            return match.span()
        position = stop
    return None


def _html_comment(text: str, position: int, budget: Budget, *, whatwg: bool) -> tuple[int, int]:
    """Return the end of the comment body and the next tokenizer position."""
    if whatwg:
        if text.startswith(">", position):
            return position, position + 1
        if text.startswith("->", position):
            return position, position + 2
    delimiter = _WHATWG_COMMENT_END if whatwg else _HTML_COMMENT_END
    close = _html_delimiter(text, position, delimiter, budget)
    return (len(text), len(text)) if close is None else close


# Elements whose body is not markup: script and style are not shown, and a textarea or title
# shows its body as written, so a <script> or <b> inside one is text, never a tag.
_HTML_RAW_TEXT = {
    tag: re.compile(rf"</{tag}\s*>", re.I) for tag in ("script", "style", "textarea", "title")
}
_SVG_MARKER = re.compile(rb"</?svg\b", re.I)
# A tag as the WHATWG tokenizer reads it, so the walk ends each tag where a browser does. After
# the name come white space, slashes, and attributes; a quoted value opens only after `=`, an
# unquoted one runs to white space or `>` and takes a trailing slash with it, and a quote
# anywhere else is part of a name. A tag name runs to white space, a slash, or `>`, so a mail
# address such as `<name@example.org>` is one element; a name holding `<` or NUL, or one longer
# than 64 bytes, is left ambiguous. Every repeat is possessive: a quote that never closes fails
# the match instead of being read again as a name.
_SCOPE_TAG = re.compile(
    rb"""<(/?)([a-zA-Z][^\x00\t\n\f\r /<>]{0,63}+)(?=[\t\n\f\r />])"""
    rb"""(?:[\t\n\f\r ]++|/(?!>)|[^\t\n\f\r />][^\t\n\f\r />=]*+"""
    rb"""(?:(?![\t\n\f\r ]*+=)|[\t\n\f\r ]*+=[\t\n\f\r ]*+"""
    rb"""(?:"[^"]*+"|'[^']*+'|[^\t\n\f\r >"'][^\t\n\f\r >]*+|(?=>))))*+"""
    rb"""(/?)>"""
)
# A doctype with no internal subset, and a processing instruction that holds no `>` before its
# own `?>`. The HTML tokenizer ends each at its first `>`, which is where an XML parser ends
# them too; a `[` could declare an entity that an XML parser expands into markup.
_SCOPE_DECLARATION = re.compile(rb"<!doctype[^<>\[]*>|<\?[^<>]*\?>", re.I)
_SCOPE_COMMENT_END = re.compile(rb"--!?>")
_SCOPE_RAW_NAMES = (*_HTML_RAW_TEXT, "xmp", "iframe", "noembed", "noframes", "noscript")
_SCOPE_RAW_END = {
    name.encode(): re.compile(rb"</" + name.encode() + rb"[ \t\r\n\f]*>", re.I)
    for name in _SCOPE_RAW_NAMES
}
# Where the tokenizer leaves a raw-text element: its name after `</`, then white space, `/`,
# or `>`. `</scripts` and `</style-x` are still body text.
_SCOPE_RAW_CLOSE = {
    name.encode(): re.compile(rb"</" + name.encode() + rb"[\t\n\f\r />]", re.I)
    for name in _SCOPE_RAW_NAMES
}
_SCOPE_SVG_SELF = re.compile(rb"<svg\b[^<>]{0,4096}?/>", re.I)
# The svg elements whose content is HTML and that the proof reads when they hold only text.
_SCOPE_TEXT_END = {
    name: re.compile(rb"</" + name + rb"[ \t\r\n\f]*>", re.I) for name in (b"title", b"desc")
}
_SCOPE_MATH_END = re.compile(rb"</math[ \t\r\n\f]*>", re.I)
_SCOPE_AMBIGUOUS = frozenset({b"foreignobject", b"plaintext", b"math"})
_SCOPE_SELECT_END = re.compile(rb"</select[ \t\r\n\f]*>", re.I)
# What a noscript element may hold for the proof to read past it. With scripting on its body is
# raw text; with scripting off it is markup, so the body is read both ways and must end at the
# same end tag. Elements that hold nothing, elements that only nest, and two whose own body is
# raw text. Anything else (a comment, a table, a form control, a script) declines.
_SCOPE_NOSCRIPT_VOID = frozenset({b"br", b"hr", b"img", b"link", b"meta", b"source"})
_SCOPE_NOSCRIPT_RAW = frozenset({b"iframe", b"style"})
_SCOPE_NOSCRIPT_FLOW = frozenset(
    {
        b"a", b"b", b"div", b"em", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"i", b"li",
        b"nav", b"ol", b"p", b"picture", b"section", b"span", b"strong", b"ul", b"video",
    }
)  # fmt: skip
# Tags the walk reads before it gives the rules their strict test. A page of one megabyte of
# three-byte tags would otherwise cost a second for each view it is read in.
_SCOPE_MAX_BYTES = 2 << 20
_SCOPE_MAX_TAGS = 32768


def _scope_raw_end(data: bytes, name: bytes, position: int) -> int | None:
    """Where a raw-text element that opens before ``position`` ends, or None to decline.

    The body runs to the first ``</name`` before white space, ``/``, or ``>``, whatever else it
    holds. A script body that holds ``<!--`` declines: from there the tokenizer can read a later
    ``</script>`` as script text. So does an end tag that carries anything but white space.
    """
    close = _SCOPE_RAW_CLOSE[name].search(data, position)
    if close is None:
        return None
    if name == b"script" and data.find(b"<!--", position, close.start()) >= 0:
        return None
    end = _SCOPE_RAW_END[name].match(data, close.start())
    return None if end is None else end.end()


def _scope_text_end(data: bytes, name: bytes, position: int) -> int | None:
    """Where a title or desc inside an svg ends when it holds only text, or None.

    There each is an svg element whose content a browser reads as HTML, or an HTML element once
    a tag has broken out of the svg. With only text inside, both readings are the text and then
    the end tag. A tag inside is read by the HTML tree builder, which can leave it open past the
    end tag that this walk pairs it with (`<div/>`, a form inside a table inside a form), and an
    element left open there makes the browser ignore the svg's own end tag.
    """
    while (following := data.find(b"<", position)) >= 0:
        after = data[following + 1 : following + 2]
        if after.isalpha() or after in (b"/", b"!", b"?", b""):
            end = _SCOPE_TEXT_END[name].match(data, following)
            return None if end is None else end.end()
        # A `<` before any other byte is text, as it is outside an svg: `a < b`.
        position = following + 1
    return None


def _scope_select_end(data: bytes, position: int, budget: int) -> int | None:
    """Where a select element that holds only text and option and optgroup tags ends, or None.

    A parser with a select insertion mode drops most other tags there, an svg among them, and a
    parser without one keeps them; with nothing else inside, both read the options and leave at
    the same end tag.
    """
    while budget > 0 and (start := data.find(b"<", position)) >= 0:
        budget -= 1
        tag = _SCOPE_TAG.match(data, start)
        if tag is None:
            return None
        position = tag.end()
        name = tag.group(2).lower()
        if name == b"select":
            return position if _SCOPE_SELECT_END.fullmatch(tag.group()) else None
        if name not in (b"option", b"optgroup"):
            return None
    return None


def _scope_noscript_end(data: bytes, position: int, budget: int) -> int | None:
    """Where a noscript element that opens before ``position`` ends in both of its readings."""
    close = _SCOPE_RAW_CLOSE[b"noscript"].search(data, position)
    end = None if close is None else _SCOPE_RAW_END[b"noscript"].match(data, close.start())
    if close is None or end is None:
        return None
    body_end = close.start()
    nested: list[bytes] = []
    while (start := data.find(b"<", position, body_end)) >= 0:
        budget -= 1
        tag = _SCOPE_TAG.match(data, start)
        if budget < 0 or tag is None or tag.end() > body_end:
            return None
        position = tag.end()
        closing, name, self_close = tag.groups()
        name = name.lower()
        if name in _SCOPE_NOSCRIPT_VOID:
            if closing:
                return None
        elif name in _SCOPE_NOSCRIPT_RAW:
            raw_end = None if closing else _scope_raw_end(data, name, position)
            if raw_end is None or raw_end > body_end:
                return None
            position = raw_end
        elif name not in _SCOPE_NOSCRIPT_FLOW or self_close:
            return None
        elif not closing:
            nested.append(name)
        elif not nested or nested.pop() != name:
            return None
    return None if nested else end.end()


def svg_scope_proven(data: bytes) -> bool:
    """Whether raw SVG delimiters can safely narrow the bundled active-content rules.

    Decline the exception on ambiguous markup or budget exhaustion. The rules then keep
    their strict match on the original bytes.
    """
    if len(data) > _SCOPE_MAX_BYTES or (marker := _SVG_MARKER.search(data)) is None:
        return False
    stack: list[bytes] = []
    position = 0
    tags = 0
    while marker is not None:
        tags += 1
        if tags > _SCOPE_MAX_TAGS:
            return False
        start = data.find(b"<", position, marker.start() + 1)
        if data.startswith(b"<!--", start):
            # A comment ends at its first `-->` or `--!>`; a `--` before that is comment text.
            ended = _SCOPE_COMMENT_END.search(data, start + 4)
            if (
                ended is None
                or marker.start() < ended.end()
                or data.startswith((b">", b"->"), start + 4)
            ):
                return False
            position = ended.end()
            continue
        if (declared := _SCOPE_DECLARATION.match(data, start)) is not None:
            if marker.start() < declared.end():
                return False
            position = declared.end()
            continue
        after = data[start + 1 : start + 2]
        if not after.isalpha() and after not in (b"/", b"!", b"?"):
            # The tokenizer emits a `<` before any other byte as text: `<>`, `< `, `<[`.
            position = start + 1
            continue
        after = data[start + 2 : start + 3]
        if data.startswith(b"</", start) and not after.isalpha() and after != b">":
            # `</` before anything but a letter or `>` opens a bogus comment that the next
            # `>` closes; an svg tag inside it would be counted by the rules, so decline.
            end = data.find(b">", start + 2)
            if end < 0 or marker.start() < end:
                return False
            position = end + 1
            continue
        tag = _SCOPE_TAG.match(data, start)
        if tag is None:
            return False
        position = tag.end()
        closing, name, self_close = tag.groups()
        name = name.lower()
        lexeme = tag.group()
        if name == b"math" and not closing and not self_close and not stack:
            # A math element outside svg that holds only text and closes: the next `<` is its
            # end tag, so nothing inside it is markup. Any other math stays ambiguous.
            math_end = _SCOPE_MATH_END.match(data, data.find(b"<", position))
            if math_end is None or marker.start() < math_end.end():
                return False
            position = math_end.end()
            continue
        if name in _SCOPE_AMBIGUOUS:
            return False
        if name in _SCOPE_TEXT_END and stack:
            if self_close and not closing:
                # `<desc/>` is an empty svg element. Once a tag has broken out of the svg it is
                # an HTML element left open, and no svg is open for it to keep open.
                continue
            text_end = None if closing else _scope_text_end(data, name, position)
            if text_end is None or marker.start() < text_end:
                return False
            position = text_end
            continue
        if name == b"select":
            # Inside an svg a select is an svg-namespace element; outside, one that holds only
            # options reads the same in a parser with a select insertion mode and one without.
            select_end = None
            if not closing and not stack:
                select_end = _scope_select_end(data, position, _SCOPE_MAX_TAGS - tags)
            if select_end is None or marker.start() < select_end:
                return False
            tags += data.count(b"<", position, select_end)
            position = select_end
            continue
        if name == b"noscript":
            # Inside an svg a noscript is an svg-namespace element in one reading and raw text in
            # another; outside, its body is read both ways.
            noscript_end = None
            if not closing and not stack:
                noscript_end = _scope_noscript_end(data, position, _SCOPE_MAX_TAGS - tags)
            if noscript_end is None or marker.start() < noscript_end:
                return False
            tags += data.count(b"<", position, noscript_end)
            position = noscript_end
            continue
        if marker.start() < position:
            if (
                marker.start() != start
                or name != b"svg"
                or _SVG_MARKER.search(data, marker.end(), position) is not None
            ):
                return False
            if closing:
                if re.fullmatch(rb"</svg[ \t\r\n\f]*>", lexeme, re.I) is None:
                    return False
            elif lexeme.endswith(b"/>") != bool(self_close):
                return False
            elif (early := _SCOPE_SVG_SELF.match(lexeme)) is not None and early.end() < len(lexeme):
                # The rules count `<svg` up to its first `/>` as a self-closing svg. One inside a
                # quoted value (`<svg a="/>">`) would close an svg that a browser keeps open.
                return False
            marker = _SVG_MARKER.search(data, position)
        if stack or name == b"svg":
            if closing:
                if not stack or stack.pop() != name:
                    return False
            elif not self_close:
                stack.append(name)
        elif not closing and name in _SCOPE_RAW_END:
            # Outside an svg the body is raw text to its end tag, whatever `<` it holds: a
            # script comparing two numbers, a style sheet with a child selector in a string.
            raw_end = _scope_raw_end(data, name, position)
            if raw_end is None or (marker is not None and marker.start() < raw_end):
                return False
            position = raw_end
    return not stack


_HTML_BLOCKS = frozenset(
    {
        "address", "article", "aside", "blockquote", "body", "caption", "center", "dd",
        "details", "dialog", "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer",
        "form", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hgroup", "hr", "html",
        "legend", "li", "main", "menu", "nav", "ol", "option", "p", "pre", "section",
        "summary", "table", "tbody", "td", "textarea", "tfoot", "th", "thead", "title", "tr",
        "ul", "svg", "text",
    }
)  # fmt: skip
_HTML_SPACE = re.compile(r"[ \t\r\n\f]+")


def _opens_as_html(head: str) -> bool:
    """Recognize HTML/SVG after a BOM, whitespace, comments, or an XML declaration.

    Comments are skipped one at a time with str.find, so no pattern can reconsider where an
    earlier comment ended.
    """
    position = 1 if head.startswith("\ufeff") else 0
    while True:
        while position < len(head) and head[position].isspace():
            position += 1
        if head.startswith("<?xml ", position):
            close = head.find("?>", position + 6)
            if close < 0:
                return False
            position = close + 2
            continue
        if not head.startswith("<!--", position):
            return _HTML_OPENER.match(head, position) is not None
        close = head.find("-->", position + 4)
        if close < 0:
            return False
        position = close + 3


def html_text_blocks(name: str, text: str, budget: Budget) -> Iterator[str]:
    """The text of each HTML block or SVG text element split by inline markup.

    A paragraph, list item, table cell, or other block is one piece; bold, links, spans,
    comments, and other inline markup inside it are dropped and their text joined, ``<br>``
    is a line break, and whitespace collapses to one space outside ``<pre>``. Script and style
    bodies are not text, and a textarea or title body is read as written, with no tags in it.
    A block whose text is one run is left to the raw and HTML-unescaped views. Two blocks are
    never joined. This is lexical text extraction. SVG tspan/textPath are inline;
    separate text elements stay separate. SVG positioning and CSS are not interpreted.

    The second pass is a bounded lexical reading of markup the WHATWG tokenizer discards
    (``<!-->``, ``--!>``, ``</>``, ``<!a<b>``, odd tag names, and tags containing ``<``).
    Chromium and pandoc agreed on the
    tested examples. Every block from the first reading is yielded, then additional blocks
    from the second.
    """
    suffix = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if suffix not in _HTML_SUFFIXES and not _opens_as_html(text[:8192]):
        return
    seen: set[str] = set()
    count = 0
    for whatwg in (False, True):
        for block in _html_blocks(text, budget, whatwg=whatwg):
            if whatwg and block in seen:
                continue
            if count >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            count += 1
            seen.add(block)
            yield block


def _html_blocks(text: str, budget: Budget, *, whatwg: bool) -> Iterator[str]:
    """Yield blocks from one tokenizer and bound its work even on duplicate blocks."""
    token = _WHATWG_TOKEN if whatwg else _HTML_TOKEN
    parts: list[str] = []
    segments = 0
    emitted = 0
    pre = 0
    svg_depth = 0

    def flush() -> str | None:
        nonlocal segments, emitted
        block = None
        if segments >= 2:
            if emitted >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            emitted += 1
            block = "".join(parts).strip(" ")
        parts.clear()
        segments = 0
        return block

    position = 0
    count = 0
    while position < len(text):
        if count % 4096 == 0:
            budget.check()
        count += 1
        if svg_depth and text.startswith("<![CDATA[", position):
            close = _html_delimiter(text, position + 9, _HTML_CDATA_END, budget)
            piece = text[position + 9 : close[0] if close is not None else len(text)]
            position = len(text) if close is None else close[1]
            # XML character data is visible text; entity-looking bytes remain literal.
            if not pre:
                piece = _HTML_SPACE.sub(" ", piece)
            if piece.strip():
                segments += 1
            parts.append(piece)
            continue
        match = token.match(text, position)
        if match is None:  # pragma: no cover - the last alternative matches any character
            break
        lexeme = match.group()
        position = match.end()
        if lexeme == "<!--":
            _, position = _html_comment(text, position, budget, whatwg=whatwg)
            continue
        if whatwg and lexeme.startswith(("<!", "<?", "</")) and not match.group(2):
            # A bogus comment, a declaration, or </>: nothing shown.
            continue
        if lexeme.startswith(("<!", "<?")) and lexeme.endswith(">"):
            continue
        tag = (match.group(2) or "").lower()
        if whatwg and tag and not lexeme.endswith(">"):
            # eof-in-tag: a tag that never closes takes the rest of the file with it.
            break
        if tag:
            if tag == "svg" and not lexeme.endswith("/>"):
                svg_depth = max(0, svg_depth + (-1 if match.group(1) else 1))
            if tag in _HTML_RAW_TEXT and not match.group(1) and not lexeme.endswith("/>"):
                # A textarea or title body is one run of shown text: never a split phrase.
                if (block := flush()) is not None:
                    yield block
                close_match = _HTML_RAW_TEXT[tag].search(text, position)
                position = len(text) if close_match is None else close_match.end()
            elif tag == "br":
                parts.append("\n")
            elif tag in _HTML_BLOCKS:
                if (block := flush()) is not None:
                    yield block
                if tag == "pre":
                    pre = max(0, pre + (-1 if match.group(1) else 1))
            continue
        piece = unescape_html(lexeme, budget)
        if not pre:
            piece = _HTML_SPACE.sub(" ", piece)
        if piece.strip():
            segments += 1
        parts.append(piece)
    budget.check()
    if (block := flush()) is not None:
        yield block


# A line comment: indentation, a leader, more leader characters, and the rest of the line. The
# leader is one of a fixed set tried at a fixed position, and every quantifier is possessive.
# A bare */ is not a leader, so it ends a block comment.
_COMMENT_LINE = re.compile(r"(?m)^[ \t]*+(//|#|--|;|'|/\*|\*(?!/))[/#;*!-]*+([^\r\n]*+)")


def _next_line(text: str, end: int) -> int:
    """Where the line after the one ending at ``end`` starts, or -1 at the end of ``text``."""
    if text.startswith("\r\n", end):
        return end + 2
    if text.startswith(("\n", "\r"), end):
        return end + 1
    return -1


# A long block's lines are joined into a chunk this often, so memory follows its length.
_LINES_PER_CHUNK = 1024


def comment_texts(text: str, budget: Budget) -> list[str]:
    """The text of each block of two or more consecutive line comments, leaders removed.

    A block is a run of adjacent lines that open with the same leader (``//``, ``#``, ``--``,
    ``;``, or ``'``), or the ``*`` lines of a ``/*`` block comment. The lines of a block are
    joined with newlines, so a sentence wrapped over two comment lines reads as it does to a
    person. An empty comment line, a line of code, or another leader ends the block, and a
    ``*`` line outside a block comment (a list item) is not a comment. A one-line comment is
    contiguous in the raw text already. Lexical only: a leader inside a string literal counts,
    and a comment after code on the same line does not.
    """
    blocks: list[str] = []
    lines: list[str] = []
    chunks: list[str] = []
    family = ""
    expected = -1

    def flush() -> None:
        if chunks or len(lines) >= 2:
            if len(blocks) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            blocks.append("\n".join(chunks + lines))
        lines.clear()
        chunks.clear()

    for count, match in enumerate(_COMMENT_LINE.finditer(text)):
        if count % 4096 == 0:
            budget.check()
        leader = match.group(1)
        kind = "*" if leader in ("/*", "*") else leader
        if match.start() != expected or kind != family or (leader == "/*" and family == "*"):
            flush()
            family = "" if leader == "*" else kind
        expected = _next_line(text, match.end())
        if not family:
            continue
        body = match.group(2).strip(" \t")
        closed = kind == "*" and body.endswith("*/")
        if closed:
            body = body[:-2].rstrip(" \t")
        if body:
            lines.append(body)
            if len(lines) >= _LINES_PER_CHUNK:
                chunks.append("\n".join(lines))
                lines.clear()
        else:
            flush()
        if closed:
            flush()
            family = ""
    flush()
    return blocks


_MARKDOWN_SUFFIXES = frozenset({"md", "markdown", "mdown", "mkd", "mkdn", "mdx"})
# A heading or YAML front matter at the start of a text file with no suffix or .txt.
_MARKDOWN_OPENER = re.compile(r"\A\ufeff?\s*+(?:#{1,6}[ \t]++\S|---[ \t]*+\r?\n)")
_MARKDOWN_FENCE = re.compile(r"[ \t]{0,3}+(`{3,}+|~{3,}+)")
_MARKDOWN_QUOTE = re.compile(r"[ \t]{0,3}+(?:>[ \t]?+)++")
_MARKDOWN_HEADING = re.compile(r"[ \t]{0,3}+#{1,6}+(?:[ \t]++|$)")
_MARKDOWN_ITEM = re.compile(r"[ \t]*+(?:[-*+]|[0-9]{1,9}+[.)])[ \t]++")
_MARKDOWN_BREAK = re.compile(
    r"[ \t]{0,3}+(?:(?:-[ \t]*+){3,}+|(?:=[ \t]*+){3,}+|(?:[*_][ \t]*+){3,}+)$"
)
# Inline markup within one line: bracketed text, as a link, image, reference, or checkbox, keeps
# its text and loses its brackets and target; emphasis and strong stars,
# strikethrough tildes, code-span backticks, and underscores at a word edge (snake_case stays).
_MARKDOWN_INLINE = re.compile(
    r"!?\[([^\[\]\r\n]{0,1024}+)\]"
    r"(?:\([^()\s]{0,2048}+(?:[ \t]++\"[^\"\r\n]{0,512}+\")?+\)|\[[^\[\]\r\n]{0,256}+\])?+"
    r"|\*++|~~++|`++|(?<![^\W_])_++|_++(?![^\W_])"
)


# One line at a time, ending where str.splitlines ends one, without building a list of every line.
_MARKDOWN_LINE = re.compile(
    r"([^\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]*+)"
    r"(?:\r\n|[\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]|\Z)"
)


def _markdown_inline(match: re.Match[str]) -> str:
    return match.group(1) or ""


# TOML basic string escapes, including \x and \e from TOML 1.1.
_CONFIG_SIMPLE = {
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    '"': '"',
    "\\": "\\",
}


_TOML_ESCAPE = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})"
    r"|([btnfre\"\\])|([ \t]*\r?\n[ \t\r\n]*))"
)


def _toml_escape(match: re.Match[str]) -> str:
    if match.group(5) is not None:
        return ""
    if match.group(4) is not None:
        return _CONFIG_SIMPLE[match.group(4)]
    code = int(match.group(1) or match.group(2) or match.group(3), 16)
    return match.group() if 0xD800 <= code <= 0xDFFF or code > 0x10FFFF else chr(code)


# Where a TOML string or comment may start.
_CONFIG_OPENER = re.compile(r"\"\"\"|'''|[\"'#]")
_CONFIG_DOUBLE = re.compile(r'(?:[^"\\\r\n]++|\\[^\r\n])*+')
_CONFIG_MULTI = re.compile(r'(?:[^"\\]++|\\.|"{1,2}(?!"))*+', re.DOTALL)


_FEED_PROLOG = re.compile(
    r"\ufeff?(?:\s++|<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^<>\[]*+(?:\[.*?\])?\s*>)*+", re.S
)
_ATOM_NAMESPACE = b"http://www.w3.org/2005/Atom"
_RSS1_NAMESPACE = b"http://purl.org/rss/1.0/"
_RDF_NAMESPACE = b"http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_RSS_CONTENT_NAMESPACE = b"http://purl.org/rss/1.0/modules/content/"
_ATOM_TEXT_FIELDS = frozenset({b"content", b"summary", b"title", b"subtitle", b"rights"})
# Generic XML character data lies between the tags of plain_xml output.
_FEED_TAG = re.compile(rb"<[^<>]*+>")
_ESCAPED_MARKUP = re.compile(r"<[A-Za-z/!?]")
# A tag's prefix (``<xhtml:p>``, ``</xhtml:p>``), so the HTML reader sees ``<p>``.
_TAG_PREFIX = re.compile(r"<(/?)[A-Za-z_][\w.-]*:(?=[A-Za-z_])")
# The root element of an XML document after its prolog, for ``xml_texts``.
_XML_DOCUMENT_ROOT = re.compile(r"<([A-Za-z_][\w.:-]*)[\s/>]")
# Names under which a file is XML whether or not it opens with a declaration.
_XML_DOCUMENT_SUFFIXES = frozenset(
    {"xml", "xsd", "xsl", "xslt", "plist", "csproj", "vbproj", "fsproj", "props", "targets"}
    | {"xaml", "resx", "nuspec", "wsdl", "kml", "gpx", "opf", "ncx", "rdf", "xlf", "xliff"}
)
# The OpenDocument text namespace, which ``odftext.odf_text_views`` reads any part by.
_ODF_TEXT_NAMESPACE = b"urn:oasis:names:tc:opendocument:xmlns:text:1.0"


def _xml_root(text: str) -> re.Match[str] | None:
    head = text[:8192]
    prolog = _FEED_PROLOG.match(head)
    return _XML_DOCUMENT_ROOT.match(head, prolog.end() if prolog else 0)


def _odf_root(text: str, root: re.Match[str]) -> bool:
    """Whether the root's own start tag binds the OpenDocument text namespace, as every part
    LibreOffice writes does. The namespace in a comment or deeper in the text does not count."""
    end = text.find(">", root.end() - 1)
    tag = text[root.start() : end if end >= 0 else len(text)]
    return _ODF_TEXT_NAMESPACE.decode() in tag


def _feed_kind(text: str) -> str | None:
    root = _xml_root(text)
    if root is None:
        return None
    # Only inspect the bounded prolog window used to identify the root.
    tag = _XML_ROOT.match(text[root.start() : 8192].encode("utf-8", "surrogatepass"))
    if tag is None:
        return None
    prefix, name, attributes = tag.groups()
    bindings = _declared(attributes)
    uri = bindings.get(prefix or b"", b"")
    if name in (b"feed", b"entry") and uri == _ATOM_NAMESPACE:
        return "atom"
    if name == b"rss" and not prefix and not uri:
        return "rss"
    if name == b"RDF" and uri == _RDF_NAMESPACE and _RSS1_NAMESPACE in bindings.values():
        return "rss1"
    return None


def _distinct_pieces(pieces: Iterable[str]) -> Iterator[str]:
    """Yield distinct pieces in order, with a bounded set for deduplication."""
    seen: set[str] = set()
    for piece in pieces:
        if piece in seen:
            continue
        if len(seen) >= MAX_TEXT_PIECES:
            raise ContentLimit("text pieces exceed 100000")
        seen.add(piece)
        yield piece


def _loose_plain_xml(data: bytes, budget: Budget, *, keep_used: bool = False) -> bytes:
    """``plain_xml`` for a document no Office reader resolves: one that declares more entities
    than are read, or expands them past the cap, is read without them rather than left
    incomplete, so its comments and CDATA sections are still read through.

    With ``keep_used``, a document whose text still refers to one of the entities it declares
    stays incomplete: a parser would expand that reference into the text, and this reading
    would not. Only a document whose declarations go unused is read without them.
    """
    try:
        return plain_xml(data, budget)
    except XmlEntityLimit:
        plain = plain_xml(data, budget, expand=False)
        if keep_used:
            doctype = _xml_doctype(data, budget)
            declared = doctype.declared if doctype is not None else frozenset()
            for count, match in enumerate(_XML_ENTITY_REF.finditer(plain)):
                if count % 4096 == 0:
                    budget.check()
                if match.group(1) in declared:
                    raise
        return plain


def _xml_nodes(plain: bytes, budget: Budget) -> Iterator[tuple[str, bool]]:
    """Each non-blank text node of ``plain_xml`` output, decoded, and whether markup an XML
    parser removes (a comment, a CDATA boundary, an internal entity) split it."""
    previous = 0
    for count, match in enumerate(_FEED_TAG.finditer(plain)):
        if count % 4096 == 0:
            budget.check()
        node, joined = xml_text(plain[previous : match.start()])
        previous = match.end()
        if node.strip():
            yield unescape_html(node.decode("utf-8", "replace"), budget), joined


def _feed_html_type(kind: str, namespace: bytes, name: bytes, attributes: bytes) -> bytes:
    if kind == "atom":
        if namespace != _ATOM_NAMESPACE or name not in _ATOM_TEXT_FIELDS:
            return b""
        for attribute in _XML_ATTRIBUTE_PAIR.finditer(attributes):
            if attribute.group(1) == b"type":
                value = _namespace(attribute.group(2) or attribute.group(3) or b"")
                if name == b"content" and value.partition(b";")[0].strip().lower() == b"text/html":
                    return b"html"
                return value
        return b""
    if name == b"description" and namespace == (_RSS1_NAMESPACE if kind == "rss1" else b""):
        return b"html"
    if name == b"encoded" and namespace == _RSS_CONTENT_NAMESPACE:
        return b"html"
    return b""


def _feed_pieces(plain: bytes, kind: str, budget: Budget) -> Iterator[str]:
    """Walk tags forward, tracking field ownership and scoped namespace declarations."""
    previous = 0
    html_type = b""
    depth = 0
    bindings: dict[bytes, bytes] = {}
    scopes: list[tuple[int, dict[bytes, bytes | None]]] = []
    xhtml: tuple[bytes, bytes, int, int] | None = None
    xhtml_spans: list[tuple[int, int]] = []
    for count, tag in enumerate(_XML_TAG.finditer(plain)):
        if count % 4096 == 0:
            budget.check()
        if previous < tag.start():
            node, joined = xml_text(plain[previous : tag.start()])
            if (joined or (html_type == b"html" and b"&" in node)) and node.strip():
                decoded = unescape_html(node.decode("utf-8", "replace"), budget)
                if joined:
                    yield decoded
                if html_type == b"html" and _ESCAPED_MARKUP.search(decoded):
                    yield from _html_blocks(decoded, budget, whatwg=False)
                    yield from _html_blocks(decoded, budget, whatwg=True)
        previous = tag.end()
        html_type = b""
        closing, prefix, name, attributes = tag.groups()
        prefix = prefix or b""
        if closing:
            if xhtml is not None and (prefix, name, depth) == xhtml[:3]:
                if len(xhtml_spans) >= MAX_TEXT_PIECES:
                    raise ContentLimit("text pieces exceed 100000")
                xhtml_spans.append((xhtml[3], tag.start()))
                xhtml = None
            depth = max(0, depth - 1)
            while scopes and scopes[-1][0] >= depth:
                for key, old in scopes.pop()[1].items():
                    if old is None:
                        bindings.pop(key, None)
                    else:
                        bindings[key] = old
        elif not attributes.endswith(b"/"):
            declared = _declared(attributes) if b"xmlns" in attributes else {}
            if declared:
                if len(scopes) >= _MAX_NAMESPACE_SCOPES:
                    raise ContentLimit("feed namespace scopes exceed 256")
                scopes.append((depth, {key: bindings.get(key) for key in declared}))
                bindings.update(declared)
            depth += 1
            html_type = _feed_html_type(kind, bindings.get(prefix, b""), name, attributes)
            if html_type == b"xhtml":
                xhtml = (prefix, name, depth, previous)
    # Keep the XML and escaped HTML findings ahead of XHTML, as in the original reader.
    for start, end in xhtml_spans:
        budget.check()
        markup = plain[start:end].replace(_XML_JOIN, b"").decode("utf-8", "replace")
        markup = _TAG_PREFIX.sub(r"<\1", markup)
        yield from _html_blocks(markup, budget, whatwg=False)
        yield from _html_blocks(markup, budget, whatwg=True)


def feed_texts(text: str, budget: Budget) -> Iterator[str]:
    """Read RSS descriptions/content and Atom text constructs under their declared type.

    XML comments, CDATA and internal entities can split a text node. Only HTML fields
    are read as escaped HTML. Atom XHTML is read by block from its inline elements.
    """
    if (kind := _feed_kind(text)) is not None:
        plain = _loose_plain_xml(text.encode("utf-8", "surrogatepass"), budget, keep_used=True)
        yield from _distinct_pieces(_feed_pieces(plain, kind, budget))


def xml_texts(name: str, text: str, budget: Budget) -> list[str]:
    """Each text node of an XML document that a comment, CDATA boundary, or internal entity
    split, joined as an XML parser (``xml.etree``, libxml2) hands it on.

    For a document that opens with an XML declaration or has an XML name
    (``_XML_DOCUMENT_SUFFIXES``), whose root is an element, and that is neither a feed
    (``feed_texts`` reads those), a document the HTML reader reads, nor a part the Office or
    OpenDocument readers read. A document ``plain_xml`` leaves as it is gives no piece. Two
    nodes are never joined, and escaped markup in a node is not read as HTML: nothing renders
    it.
    """
    suffix = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if suffix in _HTML_SUFFIXES or _opens_as_html(text[:8192]):
        return []
    if suffix not in _XML_DOCUMENT_SUFFIXES and not text.lstrip("\ufeff").startswith("<?xml"):
        return []
    root = _xml_root(text)
    if root is None or _feed_kind(text) is not None:
        return []
    data = text.encode("utf-8", "surrogatepass")
    # A part the Office or OpenDocument readers read is theirs: they join its runs already.
    if _odf_root(text, root) or _named_role(name) or _root_roles(data, budget):
        return []
    plain = _loose_plain_xml(data, budget, keep_used=True)
    if plain is data:
        return []
    return list(
        _distinct_pieces(decoded for decoded, joined in _xml_nodes(plain, budget) if joined)
    )


def config_unescaped_texts(name: str, text: str, budget: Budget) -> list[str]:
    """One piece per double-quoted YAML scalar or TOML basic string with escapes."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not base.endswith((".yaml", ".yml", ".toml")) or "\\" not in text:
        return []
    if base.endswith((".yaml", ".yml")):
        return _yaml_escaped_scalars(text, budget)

    pieces: list[str] = []
    position = 0
    size = len(text)
    count = 0
    while (match := _CONFIG_OPENER.search(text, position)) is not None:
        count += 1
        if count % 4096 == 0:
            budget.check()
        opener, start = match.group(), match.start()
        if opener == "#":
            stop = text.find("\n", start)
            position = size if stop < 0 else stop
            continue
        if opener == "'''":
            stop = text.find("'''", start + 3)
            if stop < 0:
                break
            position = stop + 3
            while position < size and position < stop + 5 and text[position] == "'":
                position += 1
            continue
        if opener == "'":
            stop = text.find("'", start + 1)
            if stop < 0 or text.find("\n", start + 1, stop) >= 0:
                break
            position = stop + 1
            continue
        if opener == '"""':
            closing = _CONFIG_MULTI.match(text, start + 3)
            if closing is None or not text.startswith('"""', closing.end()):
                break
            position = closing.end() + 3
            while position < size and position < closing.end() + 5 and text[position] == '"':
                position += 1
            body = text[start + 3 : position - 3]
        else:
            found = _CONFIG_DOUBLE.match(text, start + 1)
            close = found.end() if found else start + 1
            if close >= size or text[close] != '"':
                break
            body, position = text[start + 1 : close], close + 1
        decoded = _TOML_ESCAPE.sub(_toml_escape, body)
        if decoded != body:
            if len(pieces) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            pieces.append(decoded)
    return pieces


def _yaml_escaped_scalars(text: str, budget: Budget) -> list[str]:
    import yaml

    pieces: list[str] = []
    # Events preserve scalar style without constructing objects or resolving aliases and tags.
    loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
    try:
        for event in yaml.parse(text, Loader=loader):
            budget.check()
            if (
                not isinstance(event, yaml.ScalarEvent)
                or event.style != '"'
                or text.find("\\", event.start_mark.index, event.end_mark.index) < 0
            ):
                continue
            if len(pieces) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            pieces.append(event.value)
    except yaml.YAMLError:
        # Keep scalar events parsed before a syntax error, alongside the raw scan.
        pass
    return pieces


def markdown_texts(name: str, text: str, budget: Budget) -> list[str]:
    """The text of each Markdown paragraph, list item, or heading that inline markup splits.

    Read for a file named ``.md``, ``.markdown``, ``.mdown``, ``.mkd``, ``.mkdn``, or ``.mdx``,
    or a ``.txt`` or suffixless file that opens with a heading or front matter. Within each line,
    emphasis and strong markers, strikethrough, code-span backticks, and underscores at a word
    edge are dropped; bracketed text (a link, image, reference, or checkbox) keeps its text; and
    a ``>`` quote leader is removed. Lines of one paragraph are joined with newlines. A blank
    line, a heading, a list item, a thematic break, a code fence, or a deeper quote starts a new
    piece, and fenced code is not read, since its markers are literal; a fence closes only on
    its own character repeated at least as many times. Markers are dropped one line at a
    time, never paired across lines. A piece with nothing removed is left to the raw view.
    Lexical only, not a CommonMark renderer.
    """
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    suffix = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    if suffix not in _MARKDOWN_SUFFIXES and (
        suffix not in {"", "txt"} or _MARKDOWN_OPENER.match(text[:4096]) is None
    ):
        return []
    blocks: list[str] = []
    parts: list[str] = []
    chunks: list[str] = []
    changed = False
    fence = ""
    depth = 0

    def flush() -> None:
        nonlocal changed, depth
        if changed and (parts or chunks):
            if len(blocks) >= MAX_TEXT_PIECES:
                raise ContentLimit("text pieces exceed 100000")
            blocks.append("\n".join(chunks + parts))
        parts.clear()
        chunks.clear()
        changed = False
        depth = 0

    for count, found in enumerate(_MARKDOWN_LINE.finditer(text)):
        if count % 4096 == 0:
            budget.check()
        line = found.group(1)
        opener = _MARKDOWN_FENCE.match(line)
        if fence:
            # A closing fence is the opener's character, at least as long, and nothing after it.
            if (
                opener is not None
                and opener.group(1)[0] == fence[0]
                and len(opener.group(1)) >= len(fence)
                and not line[opener.end() :].strip()
            ):
                fence = ""
            continue
        if opener is not None:
            flush()
            fence = opener.group(1)
            continue
        if not line.strip() or _MARKDOWN_BREAK.match(line):
            flush()
            continue
        body = line
        quote = _MARKDOWN_QUOTE.match(body)
        if quote is not None:
            # A deeper quote is a new block; a shallower or unquoted line continues lazily.
            level = quote.group().count(">")
            if level > depth:
                flush()
            depth = max(depth, level)
            body = body[quote.end() :]
            changed = True
        heading = _MARKDOWN_HEADING.match(body)
        item = None if heading else _MARKDOWN_ITEM.match(body)
        marker = heading or item
        if marker is not None:
            level = depth
            flush()
            depth = level
            changed = quote is not None
            body = body[marker.end() :]
        shown = _MARKDOWN_INLINE.sub(_markdown_inline, body)
        changed = changed or shown != body
        parts.append(shown.strip(" \t"))
        if len(parts) >= _LINES_PER_CHUNK:
            chunks.append("\n".join(parts))
            parts.clear()
        if heading is not None:
            flush()
    flush()
    return blocks


_NOTEBOOK_SUFFIX = ".ipynb"


# A "text" key whose value is a string or an array, and the key before it when that key is an
# entity's "type" (entity objects in "text" and "text_entities" start with it; a message's own
# "text" follows its sender).
_CHAT_TEXT = re.compile(r'"text"[ \t\r\n]*:[ \t\r\n]*(?=[\["])')
_CHAT_ENTITY_KEY = re.compile(r'"type"[ \t\r\n]*:[ \t\r\n]*"[a-z_]{1,32}"[ \t\r\n]*,[ \t\r\n]*\Z')
_CHAT_DECODER = json.JSONDecoder()
_SURROGATE_ESCAPE = re.compile("[\ud800-\udfff]")


def chat_export_texts(text: str, budget: Budget) -> list[str]:
    """A Telegram Desktop JSON export's messages as the app shows them, one message per line.

    The export writes a message's ``text`` as one string when it is a single plain run, and
    otherwise as an array that mixes plain strings with entity objects (``{"type": "bold",
    "text": ...}``), so one bold word puts quotes, braces, and keys inside the sentence the raw
    and JSON-unescaped views read. Every message also carries ``text_entities``, which marks the
    format. Values are found lexically and decoded in place one at a time, an array only after
    the structure check has found its end, so the size of the export sets no tree to allocate
    and a value that does not decode is passed over. The transcript is one piece, in message
    order, and only when at least one message is formatted. An array that holds an object is
    joined from its strings and its objects' string ``text``; anything else in it is passed
    over, and a lone surrogate escape reads as U+FFFD.
    """
    if '"text_entities"' not in text:
        return []
    lines: list[str] = []
    formatted = False
    position = count = 0
    while (match := _CHAT_TEXT.search(text, position)) is not None:
        count += 1
        if count % 1024 == 0:
            budget.check()
        start = position = match.end()
        if _CHAT_ENTITY_KEY.search(text, max(0, match.start() - 64), match.start()) is not None:
            continue
        try:
            if text[start] == "[":
                check_json_structure(text, budget.check, embedded=True, start=start)
            value, position = _CHAT_DECODER.raw_decode(text, start)
        except JsonLimit as error:
            # Everything the check read is inside this value, so no key there is read again.
            position = max(start, error.position)
            continue
        except (ValueError, RecursionError):
            position = start
            continue
        if isinstance(value, str):
            lines.append(_SURROGATE_ESCAPE.sub("\ufffd", value))
        elif isinstance(value, list) and any(isinstance(part, dict) for part in value):
            runs = [part.get("text") if isinstance(part, dict) else part for part in value]
            joined = "".join(run for run in runs if isinstance(run, str))
            lines.append(_SURROGATE_ESCAPE.sub("\ufffd", joined))
            formatted = True
    return ["\n".join(lines)] if formatted else []


def notebook_texts(
    name: str, text: str, budget: Budget, *, html_outputs: list[str] | None = None
) -> list[tuple[str, int, bool]]:
    """Each Jupyter cell source and text output, joined, with its line count and code flag.

    nbformat stores multiline text as a list of lines, so the raw and JSON-unescaped views see
    the list's quotes and commas between two lines of one sentence. The text is a notebook when
    it is named ``.ipynb`` or holds both ``"cells"`` and ``"nbformat"``, and parses as a JSON
    object with a ``cells`` list. A cell's ``source``, a stream output's ``text``, and each
    ``text/*`` entry of an output's ``data`` is one item; two items are never joined. Malformed
    JSON gives no items; a structure budget stops allocation before decoding.
    """
    if not name.lower().endswith(_NOTEBOOK_SUFFIX) and (
        '"cells"' not in text or '"nbformat"' not in text
    ):
        return []
    try:
        check_json_structure(text, budget.check)
        document = json.loads(text)
    except JsonLimit:
        raise ContentLimit("notebook json exceeds structure limit") from None
    except (ValueError, RecursionError):
        return []
    cells = document.get("cells") if isinstance(document, dict) else None
    if not isinstance(cells, list):
        return []
    items: list[tuple[str, int, bool]] = []

    def add(value: object, code: bool, *, html_output: bool = False) -> None:
        if isinstance(value, str):
            lines = [value]
        elif isinstance(value, list) and all(isinstance(line, str) for line in value):
            lines = value
        else:
            return
        if len(items) >= MAX_TEXT_PIECES:
            raise ContentLimit("text pieces exceed 100000")
        joined = "".join(lines)
        items.append((joined, len(lines), code))
        if html_output and html_outputs is not None:
            html_outputs.append(joined)

    for count, cell in enumerate(cells):
        if count % 4096 == 0:
            budget.check()
        if not isinstance(cell, dict):
            continue
        add(cell.get("source"), cell.get("cell_type") == "code")
        outputs = cell.get("outputs")
        for output in outputs if isinstance(outputs, list) else ():
            if not isinstance(output, dict):
                continue
            add(output.get("text"), False)
            data = output.get("data")
            if isinstance(data, dict):
                for mime, value in data.items():
                    if isinstance(mime, str) and mime.startswith("text/"):
                        rich_html = (
                            mime == "text/html"
                            and document.get("nbformat") == 4
                            and cell.get("cell_type") == "code"
                            and output.get("output_type") in ("display_data", "execute_result")
                        )
                        add(value, False, html_output=rich_html)
    return items


@dataclass
class PdfStream:
    """One stream of a PDF, decoded once and shared by the ``pdf-flate`` and ``pdf-text`` views.

    ``inflated`` is the FlateDecode output when it sniffs as text (what ``pdf-flate`` reads).
    ``text`` is that, or the stream's own bytes when it has no filter and sniffs as text, which
    is how an uncompressed content stream or ToUnicode CMap arrives. ``number`` is the object
    number of the nearest ``N G obj`` header before the stream keyword.
    """

    offset: int
    number: int | None
    inflated: bytes | None
    text: bytes | None
    # The filter, from ``UNREAD_FILTERS``, that keeps page content from being read: a stream a
    # ``/Contents`` entry names, or a form XObject, whose filter chain this view cannot decode.
    unread: str | None = None


_PDF_OBJ_HEADER = re.compile(
    rb"(?<![0-9])([0-9]{1,10})[\x00\t\n\f\r ]+[0-9]{1,5}[\x00\t\n\f\r ]+obj\b"
)


def pdf_streams(
    data: bytes, budget: Budget, decoded: dict[int, bytes | None] | None = None
) -> list[PdfStream]:
    """Decode every stream in ``data`` once, under the same limits ``pdf_views`` documents."""
    if not data.startswith(b"%PDF"):
        return []
    streams: list[PdfStream] = []
    objects: dict[tuple[int, int], PdfValue | None] = {}
    contents: set[int] | None = None
    # (index into streams, filter) for each stream whose filter chain was not decoded.
    unread: list[tuple[int, str]] = []
    for count, start in enumerate(_PDF_STREAM.finditer(data)):
        if count >= MAX_PDF_STREAMS:
            raise ContentLimit("pdf streams exceed 2000")
        budget.check()
        if data[max(0, start.start() - 3) : start.start()] == b"end":
            continue
        if decoded is not None and start.start() in decoded:
            # A stream that the PDF object or action check already inflated and charged.
            inflated = decoded[start.start()]
        else:
            inflated, reason = _pdf_stream_decode(data, start, budget, objects)
            if reason is not None:
                unread.append((len(streams), reason))
            if decoded is not None:
                # Object-stream indexing reads this same dict. Recording the bytes
                # keeps the expansion budget from counting the stream a second time.
                decoded[start.start()] = inflated
        content = inflated
        inflated = inflated if inflated and sniff(inflated) == "text" else None
        text = inflated
        stream_dict = None
        if text is None:
            stream_dict = _pdf_stream_dict(data, start.start())
            if stream_dict is not None and b"/Filter" not in stream_dict:
                end = _PDF_END.search(data, start.end())
                raw = data[start.end() : end.start() if end else len(data)]
                content = raw
                text = raw if raw and sniff(raw) == "text" else None
        number = None
        for header in _PDF_OBJ_HEADER.finditer(data, max(0, start.start() - 4096), start.start()):
            number = int(header.group(1))
        if text is None and content and number is not None and b"BT" in content:
            # A page's content stream is read whatever its bytes look like: an inline image or
            # a binary string before the text fails the sniff, and every reader still shows the
            # page. Only a stream a /Contents entry names, whose dictionary marks it as neither
            # an image, a form, nor a font program, is read this way; pdf-flate is unchanged.
            if contents is None:
                contents = _contents_refs(data, budget)
            if number in contents:
                if stream_dict is None:
                    stream_dict = _pdf_stream_dict(data, start.start())
                if stream_dict is not None and not (_NOT_CONTENT_KEYS & stream_dict.keys()):
                    text = content
        streams.append(PdfStream(start.start(), number, inflated, text))
    if unread:
        _mark_unread(data, streams, unread, budget)
    return streams


# The filter names an unread stream is reported under: the standard filters of ISO 32000-1
# Table 6, by full name and by the inline-image abbreviation. Any other name is ``other``, so a
# report never carries a name taken from the file.
_FILTER_LABELS = {
    **{name: name[1:].decode() for name in _PDF_FILTERS.values()},
    **{key: value[1:].decode() for key, value in _PDF_FILTERS.items()},
    b"/CCITTFaxDecode": "CCITTFaxDecode",
    b"/CCF": "CCITTFaxDecode",
    b"/DCTDecode": "DCTDecode",
    b"/DCT": "DCTDecode",
    b"/JBIG2Decode": "JBIG2Decode",
    b"/JPXDecode": "JPXDecode",
    b"/Crypt": "Crypt",
}
UNREAD_FILTERS = frozenset(_FILTER_LABELS.values()) | {"other"}


def _unread_label(
    data: bytes,
    stream_dict: dict[bytes, PdfValue],
    objects: dict[tuple[int, int], PdfValue | None],
    budget: Budget,
) -> str:
    """The first filter of the chain this view does not decode, or the last one when every
    filter is an ASCII stage with nothing after it, as a ``UNREAD_FILTERS`` label."""
    filters = _pdf_resolve(data, stream_dict.get(b"/Filter"), objects, budget)
    chain = filters if isinstance(filters, list) else [filters]
    label = "other"
    for item in chain:
        name = _pdf_resolve(data, item, objects, budget)
        label = _FILTER_LABELS.get(name, "other") if isinstance(name, bytes) else "other"
        if not isinstance(name, bytes) or name not in _PDF_FILTERS:
            break
    return label


def _mark_unread(
    data: bytes, streams: list[PdfStream], unread: list[tuple[int, str]], budget: Budget
) -> None:
    """Set ``unread`` on each stream that is page content: one a ``/Contents`` entry names,
    in the file's own bytes or in an object stream, whose dictionary marks it as no image, form,
    or font program, or a form XObject, which a page draws the same way. An image, a font, an
    object stream, or a stream nothing names as content is not page text, so it is not marked.
    """
    named: set[int] | None = None
    for index, reason in unread:
        stream = streams[index]
        stream_dict = _pdf_stream_dict(data, stream.offset)
        if stream_dict is None:
            continue
        if stream_dict.get(b"/Subtype") == b"/Form":
            streams[index] = replace(stream, unread=reason)
            continue
        if stream.number is None or _NOT_CONTENT_KEYS & stream_dict.keys():
            continue
        if named is None:
            named = _contents_refs(data, budget)
            for other in streams:
                if other.inflated:
                    other_dict = _pdf_stream_dict(data, other.offset)
                    if other_dict is not None and other_dict.get(b"/Type") == b"/ObjStm":
                        named |= _contents_refs(other.inflated, budget)
            # A /Contents value may be a reference to an array object (ISO 32000-1, 7.7.3.3).
            arrays: dict[int, set[int]] = {}
            for count, match in enumerate(_ARRAY_OBJECT.finditer(data)):
                if count % 4096 == 0:
                    budget.check()
                refs = {int(ref.group(1)) for ref in _ARRAY_REF.finditer(match.group(2))}
                arrays.setdefault(int(match.group(1)), set()).update(refs)
            for number in named & arrays.keys():
                named.update(arrays[number])
        if stream.number in named:
            streams[index] = replace(stream, unread=reason)


# Keys of a stream that is not a page's content: an image, a form or other drawn object, or a
# font program (/Length1 to /Length3).
_NOT_CONTENT_KEYS = frozenset(
    {b"/Subtype", b"/Type", b"/PatternType", b"/BBox", b"/Matrix"}
    | {b"/Length1", b"/Length2", b"/Length3"}
)
_PDF_WS = rb"[\x00\t\n\f\r ]"
_CONTENTS_REF = re.compile(
    rb"/Contents"
    + _PDF_WS
    + rb"*+(?:([0-9]{1,10})"
    + _PDF_WS
    + rb"++[0-9]{1,5}"
    + _PDF_WS
    + rb"++R|\[([0-9R\x00\t\n\f\r ]{0,65536}+)\])"
)
_ARRAY_REF = re.compile(rb"([0-9]{1,10})" + _PDF_WS + rb"++[0-9]{1,5}" + _PDF_WS + rb"++R")


# An object whose value is an array of references, written in the file's own bytes.
_ARRAY_OBJECT = re.compile(
    rb"(?<![0-9])([0-9]{1,10})"
    + _PDF_WS
    + rb"++[0-9]{1,5}"
    + _PDF_WS
    + rb"++obj"
    + _PDF_WS
    + rb"*+\[([0-9R\x00\t\n\f\r ]{0,65536}+)\]"
)


def _contents_refs(data: bytes, budget: Budget) -> set[int]:
    """Object numbers a ``/Contents`` entry in the file's own bytes names, directly or in a
    direct array."""
    found: set[int] = set()
    for count, match in enumerate(_CONTENTS_REF.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        if match.group(1) is not None:
            found.add(int(match.group(1)))
        else:
            found.update(int(ref.group(1)) for ref in _ARRAY_REF.finditer(match.group(2)))
    return found


def pdf_views(
    data: bytes,
    budget: Budget,
    decoded: dict[int, bytes | None] | None = None,
    streams: list[PdfStream] | None = None,
) -> Iterator[tuple[str, bytes]]:
    """Inflate FlateDecode streams that hold text and return them as one ``pdf-flate`` view.

    The filter is read from the stream's own dictionary, the one value between the object
    header and ``stream``, so nested dictionaries such as ``/DecodeParms`` do not hide it. A PNG
    or TIFF predictor is reversed after inflation; when it cannot be (parameters out of range,
    a predictor a reader rejects, an unknown PNG row type) the inflated bytes are kept as they
    are, so no stream that inflates drops out of the view. ASCIIHexDecode and ASCII85Decode
    stages before FlateDecode are decoded first, and the ``/DecodeParms`` entry at FlateDecode's
    position in the chain selects the predictor. When no dictionary parses, a stream is
    inflated if ``/FlateDecode`` is in the 1 KB before it.
    Content and object streams are text once inflated, so the lexical rules and PDF name
    checks can read them. Fonts, images, and other binary streams are dropped after inflation.
    Each stream is capped at the file limit, the total at the shared expansion budget, and the
    deadline is checked between chunks, so a decompression bomb ends the scan as incomplete.
    ``decoded`` holds object streams that were already inflated, by stream offset; they are
    reused so the same bytes are not inflated or charged twice.
    """
    if streams is None:
        streams = pdf_streams(data, budget, decoded)
    parts = [stream.inflated for stream in streams if stream.inflated]
    if parts:
        joined = b"\n".join(parts)
        yield "pdf-flate", joined
        # Text a PDF shows can itself be base64; its streams are not otherwise decoded.
        for encoded in base64_texts(joined.decode("latin-1"), budget):
            yield "base64-decoded", _derived(encoded, budget)


def _pdf_stream_bytes(
    data: bytes,
    start: re.Match[bytes],
    budget: Budget,
    objects: dict[tuple[int, int], PdfValue | None],
) -> bytes | None:
    """The decoded bytes of the stream whose keyword ``start`` matched, or None."""
    return _pdf_stream_decode(data, start, budget, objects)[0]


def _pdf_stream_decode(
    data: bytes,
    start: re.Match[bytes],
    budget: Budget,
    objects: dict[tuple[int, int], PdfValue | None],
    *,
    flate_size: Callable[[int], None] | None = None,
) -> tuple[bytes | None, str | None]:
    """The decoded bytes of the stream whose keyword ``start`` matched, or None, and the
    ``UNREAD_FILTERS`` label of the filter that kept a stream that is not an image from being
    decoded: one this view has no decoder for, or LZW or RunLength past its size cap. A stream
    that is decoded, an image, one with no parsable dictionary, and one whose decoder fails on
    its bytes have no label.

    None means the chain does not reach FlateDecode, LZWDecode, or RunLengthDecode through
    ASCIIHexDecode and ASCII85Decode stages alone, or the stream does not decode. A stream that
    decodes is never dropped over its predictor, and a RunLength stream has none: parameters
    this view will not apply leave the decoded bytes as they are, for ``sniff`` and the text
    rules to judge.
    """
    stream_dict = _pdf_stream_dict(data, start.start())
    end = _PDF_END.search(data, start.end())
    body = data[start.end() : end.start() if end else len(data)]
    # Each stream this decodes leaves the unit's ``pdf-stream`` coverage: inspected, a filter
    # with no decoder, a size cap, or a corrupt stream. It records; it decides nothing.
    reader = CoverageReader.pdf_stream

    def corrupt() -> None:
        budget.cover(reader, CoverageState.parse_failed)

    if stream_dict is None:
        # No parsable dictionary ends at this keyword: inflate when FlateDecode is near.
        if b"/FlateDecode" not in data[max(0, start.start() - 1024) : start.start()]:
            return None, None
        budget.cover(reader, CoverageState.inspected)
        return _inflate(body, budget, corrupt=corrupt), None
    plan = _pdf_flate_plan(data, stream_dict, objects, budget)
    if plan is None:
        if b"/Filter" not in stream_dict or stream_dict.get(b"/Subtype") == b"/Image":
            return None, None
        budget.cover(reader, CoverageState.unsupported)
        return None, _unread_label(data, stream_dict, objects, budget)
    stages, parms, kind = plan
    if kind != _PDF_FLATE and (
        stream_dict.get(b"/Subtype") == b"/Image" or b"/Width" in stream_dict
    ):
        # RunLengthDecode is an image filter as often as not; an image holds no text.
        return None, None
    for stage in stages:
        body = _ascii_hex(body, budget) if stage == _PDF_HEX else _ascii85(body, budget)
    budget.cover(reader, CoverageState.inspected)
    if kind == _PDF_LZW:
        if len(body) > MAX_LZW_BYTES:
            budget.cover(reader, CoverageState.budget)
            return None, "LZWDecode"
        early = _pdf_resolve(data, parms.get(b"/EarlyChange"), objects, budget)
        inflated = _lzw(body, 0 if early == b"0" else 1, budget)
    elif kind == _PDF_RUN_LENGTH:
        if len(body) > MAX_RUN_LENGTH_BYTES:
            budget.cover(reader, CoverageState.budget)
            return None, "RunLengthDecode"
        inflated = _run_length(body, budget)
    else:
        inflated = _inflate(body, budget, corrupt=corrupt, flate_size=flate_size)
    if not inflated or kind == _PDF_RUN_LENGTH:
        # RunLengthDecode takes no parameters (ISO 32000-1, Table 6); readers apply none.
        return inflated, None
    predictor = _pdf_predictor(parms)
    if predictor is None:
        return inflated, None
    decoded = _unpredict(inflated, predictor, budget)
    return (inflated if decoded is None else decoded), None


@dataclass(frozen=True)
class PdfObjectStream:
    """One readable object stream: the offset of its ``stream`` keyword, the object numbers
    and offsets its header lists, in that order, its /First, and its decoded bytes."""

    offset: int
    numbers: list[int]
    offsets: list[int]
    first: int
    data: bytes | memoryview


class PdfObjects:
    """Every definition of a PDF object in one file: raw ``N G obj`` and object-stream members.

    Object streams are indexed on first use, including for a referenced /OpenAction or
    an image layout check. Members are kept as offsets into the
    decoded streams, whose bytes the scan budget already counts.

    ISO 32000-1 7.5.7: an object stream's dictionary has /Type /ObjStm, /N, and /First; its
    decoded data starts with /N pairs of object number and offset, and the objects follow at
    /First. Objects in a stream have generation 0. A stream with /N 0 holds no objects and is
    still readable, so it does not make the file opaque. A stream whose dictionary does not
    parse, a header that does not parse, or offsets outside its data is skipped, so its objects
    stay unresolved. More than ``MAX_PDF_DEFINITIONS`` definitions of one object return one empty
    body, which is not a page open.
    """

    def __init__(self, data: bytes, budget: Budget) -> None:
        self._data = data
        self._budget = budget
        self._raw = PdfRawObjects(data, budget.check)
        # Inflated bytes, or a view into ``data`` for an unfiltered stream, so overlapping
        # unfiltered declarations share the file's buffer instead of each holding a copy.
        self._streams: list[bytes | memoryview] = []
        self._members: dict[int, list[tuple[int, int, int]]] | None = None
        # Inflated streams by the offset of their ``stream`` keyword, for ``pdf_views``
        # to reuse: the same bytes are neither inflated nor charged to the budget twice.
        self.decoded: dict[int, bytes | None] = {}
        # True when an object stream could not be read, so an object may be defined in it.
        self._opaque = False
        # Each readable object stream, in file order.
        self._tables: list[PdfObjectStream] = []

    def prime(self, keys: Iterable[tuple[int, int]]) -> None:
        self._raw.prime(keys)

    def compressed_image_spans(self) -> list[tuple[int, int]]:
        """Raw image bodies whose complete Flate stream yields exactly the declared samples."""
        from yara_gate.pdfpages import flate_images

        spans = []
        for pos, length, samples in flate_images(self._data, self, self._budget):
            start = _PDF_STREAM.match(self._data, pos)
            if start is None or pos in self.decoded:
                continue
            consumed: list[int] = []
            inflated, _ = _pdf_stream_decode(
                self._data, start, self._budget, {}, flate_size=consumed.append
            )
            self.decoded[pos] = inflated
            if consumed == [length] and inflated is not None and len(inflated) == samples:
                spans.append((start.end(), start.end() + length))
        return spans

    def __call__(self, number: int, generation: int) -> list[bytes]:
        found = list(self._raw(number, generation))
        if generation == 0:
            if self._members is None:
                self._members = self._index()
            for stream, begin, stop in self._members.get(number, []):
                # Only the window is ever parsed, as for a raw definition, so a lookup copies at
                # most that much of each member however many declarations reach one tail.
                window = min(stop, begin + _PDF_VALUE_WINDOW)
                found.append(bytes(self._streams[stream][begin:window]))
        if self._opaque:
            # An unreadable object stream may redefine this object as any action.
            found.append(b"")
        if len(found) > MAX_PDF_DEFINITIONS:
            return [b""]
        return found

    @property
    def opaque(self) -> bool:
        """True when an object stream could not be read, so an object may be defined in it."""
        if self._members is None:
            self._members = self._index()
        return self._opaque

    def object_streams(self) -> list[PdfObjectStream]:
        """Each readable object stream with its header as written. A cross-reference entry
        names a member by its position in the header, and a reader may take the objects in
        the order they are written instead of at the header's offsets."""
        if self._members is None:
            self._members = self._index()
        return self._tables

    def stream_members(self) -> Iterator[tuple[int, memoryview]]:
        """Bounded, already budgeted object-stream members; no raw-header lookalikes."""
        if self._members is None:
            self._members = self._index()
        for number, definitions in self._members.items():
            for stream, begin, stop in definitions:
                self._budget.check()
                yield number, memoryview(self._streams[stream])[begin:stop]

    def _index(self) -> dict[int, list[tuple[int, int, int]]]:
        members: dict[int, list[tuple[int, int, int]]] = {}
        data = self._data
        if not data.startswith(b"%PDF"):
            return members
        objects: dict[tuple[int, int], PdfValue | None] = {}
        for count, start in enumerate(_PDF_STREAM.finditer(data)):
            if count >= MAX_PDF_STREAMS:
                raise ContentLimit("pdf streams exceed 2000")
            self._budget.check()
            if data[max(0, start.start() - 3) : start.start()] == b"end":
                continue
            stream_dict = _pdf_stream_dict(data, start.start())
            if stream_dict is None or stream_dict.get(b"/Type") != b"/ObjStm":
                continue
            member = self._read_objstm(start, stream_dict, objects)
            if member is None:
                self._opaque = True
                continue
            decoded, numbers, offsets, origin = member
            self._tables.append(PdfObjectStream(start.start(), numbers, offsets, origin, decoded))
            self._streams.append(decoded)
            stream = len(self._streams) - 1
            # A stream with /N 0 is empty, not unreadable: it is recorded and has no members.
            bounds = [*offsets[1:], len(decoded) - origin] if offsets else []
            for number, offset, stop in zip(numbers, offsets, bounds, strict=True):
                slot = members.setdefault(number, [])
                if len(slot) <= MAX_PDF_DEFINITIONS:
                    slot.append((stream, origin + offset, origin + stop))
        return members

    def _read_objstm(
        self,
        start: re.Match[bytes],
        stream_dict: dict[bytes, PdfValue],
        objects: dict[tuple[int, int], PdfValue | None],
    ) -> tuple[bytes | memoryview, list[int], list[int], int] | None:
        """Decoded bytes, object numbers, offsets and /First of one object stream, or None."""
        total, first = stream_dict.get(b"/N"), stream_dict.get(b"/First")
        if not (isinstance(total, bytes) and total.isdigit()):
            return None
        if not (isinstance(first, bytes) and first.isdigit()):
            return None
        pairs, origin = 2 * int(total), int(first)
        if pairs > 2 * MAX_OBJSTM_OBJECTS:
            return None
        data = self._data
        filters = _pdf_resolve(data, stream_dict.get(b"/Filter"), objects, self._budget)
        if isinstance(filters, list) and len(filters) > 1:
            # Decoding stops at the first FlateDecode, so a filter after it (ASCIIHexDecode, a
            # second Flate pass) is still encoded and the objects inside are not the ones a
            # reader sees. Only ASCII stages may come before it, as the last filter.
            names = [_pdf_resolve(data, item, objects, self._budget) for item in filters]
            if names[-1] not in _PDF_FLATE_NAMES or not all(
                name in _PDF_ASCII_STAGES for name in names[:-1]
            ):
                return None
        if start.start() not in self.decoded:
            self.decoded[start.start()] = _pdf_stream_bytes(data, start, self._budget, objects)
        decoded: bytes | memoryview | None = self.decoded[start.start()]
        if decoded is None and b"/Filter" not in stream_dict:
            # No filter: the stream is its own bytes, which a reader parses as they are. These
            # stay out of ``decoded``, which feeds the inflated view. A view, not a copy: nothing
            # is expanded, and declarations that share one ``endstream`` share one buffer.
            end = _PDF_END.search(data, start.end())
            decoded = memoryview(data)[start.end() : end.start() if end else len(data)]
        if not decoded or origin > len(decoded):
            return None
        header = bytes(decoded[:origin]).split()
        if len(header) < pairs or not all(item.isdigit() for item in header[:pairs]):
            return None
        numbers = [int(item) for item in header[0:pairs:2]]
        offsets = [int(item) for item in header[1:pairs:2]]
        if any(b < a for a, b in zip(offsets, offsets[1:], strict=False)):
            return None
        if offsets and origin + offsets[-1] > len(decoded):
            return None
        return decoded, numbers, offsets, origin


def _pdf_tokens(
    data: bytes, position: int, stop: int, until: frozenset[bytes] = frozenset()
) -> list[bytes] | None:
    """Tokens in ``data[position:stop]``, or None when a string crosses ``stop``.

    Whitespace and comments are dropped, a literal string becomes ``()``, a hex string ``<>``,
    and names are #xx-decoded. A keyword token in ``until`` ends the list early, before any
    bytes after it are lexed.
    """
    tokens: list[bytes] = []
    while position < stop:
        match = _PDF_LEX.match(data, position, stop)
        if match is None:
            return None
        token = match.group()
        position = match.end()
        first = token[:1]
        if first in b"\x00\t\n\f\r " or first == b"%":
            continue
        if token == b"(":
            position = _pdf_string_end(data, position, stop)
            if position < 0:
                return None
            tokens.append(b"()")
        elif first == b"<" and token != b"<<":
            tokens.append(b"<>")
        elif first == b"/":
            tokens.append(_decode_pdf_name(token))
        elif token in until:
            return tokens
        else:
            tokens.append(token)
    return tokens


def _pdf_string_end(
    data: bytes, position: int, stop: int, check: Callable[[], None] | None = None
) -> int:
    """The index after the ``)`` closing a literal string, or -1 when none comes before ``stop``."""
    depth = 1
    next_check = position
    while position < stop:
        if check is not None and position >= next_check:
            check()
            next_check = position + 4096
        char = data[position]
        if char == 0x5C:
            position += 2
            continue
        position += 1
        if char == 0x28:
            depth += 1
        elif char == 0x29:
            depth -= 1
            if not depth:
                return position
    return -1


def _pdf_value(
    tokens: list[bytes], index: int, nesting: int = 0, *, reject_duplicates: bool = False
) -> tuple[PdfValue, int]:
    """Parse one object at ``tokens[index]``. Raises IndexError or ValueError when malformed."""
    if nesting > _PDF_MAX_NESTING:
        raise ValueError("nesting")
    token = tokens[index]
    if token == b"<<":
        entries: dict[bytes, PdfValue] = {}
        index += 1
        while tokens[index] != b">>":
            key = tokens[index]
            if not key.startswith(b"/"):
                raise ValueError("key")
            if reject_duplicates and key in entries:
                raise ValueError("duplicate key")
            entries[key], index = _pdf_value(
                tokens, index + 1, nesting + 1, reject_duplicates=reject_duplicates
            )
        return entries, index + 1
    if token == b"[":
        items: list[PdfValue] = []
        index += 1
        while tokens[index] != b"]":
            item, index = _pdf_value(
                tokens, index, nesting + 1, reject_duplicates=reject_duplicates
            )
            items.append(item)
        return items, index + 1
    if token in (b">>", b"]"):
        raise ValueError("close")
    following = tokens[index + 1 : index + 3]
    if token.isdigit() and len(following) == 2 and following[0].isdigit() and following[1] == b"R":
        return (int(token), int(following[0])), index + 3
    return token, index + 1


def _pdf_stream_dict(data: bytes, stream_at: int) -> dict[bytes, PdfValue] | None:
    """The dictionary between an object header and the ``stream`` keyword.

    Headers in the window are tried from the nearest back, and the first one followed by exactly
    one dictionary wins, so a ``(2 0 obj)`` string inside the dictionary is not taken for one.
    """
    window = max(0, stream_at - _PDF_DICT_WINDOW)
    for header in reversed(list(_PDF_OBJ.finditer(data, window, stream_at))):
        tokens = _pdf_tokens(data, header.end(), stream_at)
        if not tokens or tokens[0] != b"<<":
            continue
        try:
            value, used = _pdf_value(tokens, 0)
        except (IndexError, ValueError):
            continue
        if isinstance(value, dict) and used == len(tokens):
            return value
    return None


def _last_match(
    pattern: re.Pattern[bytes], data: bytes, start: int, stop: int
) -> re.Match[bytes] | None:
    found = deque(pattern.finditer(data, start, stop), maxlen=1)
    return found[0] if found else None


def _pdf_resolve(
    data: bytes,
    value: PdfValue | None,
    objects: dict[tuple[int, int], PdfValue | None],
    budget: Budget,
) -> PdfValue | None:
    """Follow one indirect reference to a top-level object; anything else is returned as is.

    A reference not met before costs one pass over the file, and one filter array can hold
    hundreds of them, so the deadline is checked before each pass.
    """
    if not isinstance(value, tuple):
        return value
    if value not in objects:
        budget.check()
        number, generation = value
        pattern = re.compile(
            rb"(?<![0-9])%d[\x00\t\n\f\r ]+%d[\x00\t\n\f\r ]+obj" % (number, generation)
        )
        header = _last_match(pattern, data, 0, len(data))
        resolved: PdfValue | None = None
        if header is not None:
            # Stop at the object's ``endobj`` or ``stream`` token: a lone ``>`` after it, such as
            # an ASCIIHex stream's end marker or a byte in a binary stream, has no token and
            # would void the whole window.
            stop = min(len(data), header.end() + 4096)
            tokens = _pdf_tokens(data, header.end(), stop, _PDF_OBJ_END)
            try:
                resolved = _pdf_value(tokens, 0)[0] if tokens else None
            except (IndexError, ValueError):
                resolved = None
        objects[value] = None if isinstance(resolved, tuple) else resolved
    return objects[value]


def _pdf_flate_plan(
    data: bytes,
    stream_dict: dict[bytes, PdfValue],
    objects: dict[tuple[int, int], PdfValue | None],
    budget: Budget,
) -> tuple[tuple[bytes, ...], dict[bytes, PdfValue], bytes] | None:
    """The ASCII stages before the decoding filter, that filter's parameters, and the filter
    (FlateDecode, LZWDecode, or RunLengthDecode), or None.

    None when the chain does not reach one of those through ASCIIHexDecode and ASCII85Decode
    alone. With a ``/DecodeParms`` array, the entry at the filter's index applies, as in pdf.js
    and MuPDF. A lone dictionary applies when the filter is the first one.
    """
    filters = _pdf_resolve(data, stream_dict.get(b"/Filter"), objects, budget)
    chain = filters if isinstance(filters, list) else [filters]
    stages: list[bytes] = []
    for index, item in enumerate(chain):
        name = _pdf_resolve(data, item, objects, budget)
        kind = _PDF_FILTERS.get(name) if isinstance(name, bytes) else None
        if kind is None:
            return None
        if kind not in _PDF_TERMINALS:
            stages.append(kind)
            continue
        parms = _pdf_resolve(data, stream_dict.get(b"/DecodeParms"), objects, budget)
        if isinstance(parms, list):
            parms = (
                _pdf_resolve(data, parms[index], objects, budget) if index < len(parms) else None
            )
        elif index:
            parms = None
        return tuple(stages), parms if isinstance(parms, dict) else {}, kind
    return None


def _pdf_predictor(parms: dict[bytes, PdfValue]) -> tuple[int, int, int, int] | None:
    """(Predictor, Colors, BitsPerComponent, Columns), or None for one a reader rejects.

    A missing or non-integer Predictor means none, as in pdf.js. TIFF is decoded at 8 bits per
    component; other TIFF depths return None and keep the stream out of the view.
    """

    def number(key: bytes, default: int) -> int:
        value = parms.get(key)
        if isinstance(value, bytes) and _PDF_INT.fullmatch(value):
            return int(value)
        return default

    predictor = number(b"/Predictor", 1)
    if predictor <= 1:
        return (1, 1, 8, 1)
    colors = number(b"/Colors", 1)
    bits = number(b"/BitsPerComponent", 8)
    columns = number(b"/Columns", 1)
    if not (1 <= colors <= 32 and bits in (1, 2, 4, 8, 16) and 1 <= columns <= MAX_FILE_BYTES):
        return None
    if predictor == 2:
        return (2, colors, bits, columns) if bits == 8 else None
    if 10 <= predictor <= 15:
        return (predictor, colors, bits, columns)
    return None


def _unpredict(data: bytes, predictor: tuple[int, int, int, int], budget: Budget) -> bytes | None:
    """Reverse a TIFF or PNG predictor. Only the first 4096 bytes are decoded unless they are text.

    ``sniff`` reads no further than that prefix, so a binary image costs one short pass.
    """
    kind, colors, bits, columns = predictor
    if kind == 1:
        return data
    pixel = max(1, (colors * bits + 7) // 8)
    # A row is never longer than the data, so clamping it decodes the same bytes and bounds the
    # row buffer, which /Columns up to the file limit times 32 colors at 16 bits would not.
    row = min((colors * bits * columns + 7) // 8, max(1, len(data)))
    decode = _tiff_rows if kind == 2 else _png_rows
    head = decode(data, row, pixel, budget, 4096)
    if head is None or sniff(head) != "text":
        return None
    return decode(data, row, pixel, budget, None)


def _tiff_rows(data: bytes, row: int, pixel: int, budget: Budget, limit: int | None) -> bytes:
    output = bytearray()
    for start in range(0, len(data), row):
        if limit is not None and len(output) >= limit:
            break
        budget.check()
        line = bytearray(data[start : start + row])
        for index in range(pixel, len(line)):
            if index % _PREDICTOR_CHECK == 0:
                budget.check()
            line[index] = (line[index] + line[index - pixel]) & 0xFF
        output += line
    return bytes(output)


def _png_rows(data: bytes, row: int, pixel: int, budget: Budget, limit: int | None) -> bytes | None:
    """PNG row filters (None, Sub, Up, Average, Paeth); an unknown filter type returns None."""
    output = bytearray()
    previous = bytearray(row)
    position = 0
    while position < len(data):
        if limit is not None and len(output) >= limit:
            break
        budget.check()
        kind = data[position]
        line = bytearray(data[position + 1 : position + 1 + row])
        position += 1 + row
        size = len(line)
        if kind == 1:
            for index in range(pixel, size):
                if index % _PREDICTOR_CHECK == 0:
                    budget.check()
                line[index] = (line[index] + line[index - pixel]) & 0xFF
        elif kind == 2:
            for chunk in range(0, size, _PREDICTOR_CHECK):
                budget.check()
                stop = min(size, chunk + _PREDICTOR_CHECK)
                line[chunk:stop] = bytes(
                    (a + b) & 0xFF
                    for a, b in zip(line[chunk:stop], previous[chunk:stop], strict=True)
                )
        elif kind == 3:
            for index in range(size):
                if index % _PREDICTOR_CHECK == 0:
                    budget.check()
                left = line[index - pixel] if index >= pixel else 0
                line[index] = (line[index] + ((left + previous[index]) >> 1)) & 0xFF
        elif kind == 4:
            for index in range(size):
                if index % _PREDICTOR_CHECK == 0:
                    budget.check()
                left = line[index - pixel] if index >= pixel else 0
                up = previous[index]
                corner = previous[index - pixel] if index >= pixel else 0
                estimate = left + up - corner
                near_left, near_up = abs(estimate - left), abs(estimate - up)
                near_corner = abs(estimate - corner)
                if near_left <= near_up and near_left <= near_corner:
                    best = left
                elif near_up <= near_corner:
                    best = up
                else:
                    best = corner
                line[index] = (line[index] + best) & 0xFF
        elif kind != 0:
            return None
        output += line
        previous[:size] = line
    return bytes(output)


def _pdf_grow(output: bytearray, piece: bytes, budget: Budget) -> None:
    """Append one decoded piece within the per-stream cap and the shared expansion budget."""
    budget.expanded += len(piece)
    if budget.expanded > MAX_EXTRACT_BYTES:
        raise ContentLimit("extracted size exceeds 500MB")
    output += piece
    if len(output) > MAX_FILE_BYTES:
        raise ContentLimit("pdf stream exceeds 100MB")


def _ascii_hex(raw: bytes, budget: Budget) -> bytes:
    """ASCIIHexDecode as pdf.js reads it: ``>`` ends the data, other non-hex bytes are skipped,
    and an odd final digit is followed by 0."""
    end = raw.find(b">")
    if end >= 0:
        raw = raw[:end]
    output = bytearray()
    carry = b""
    for start in range(0, len(raw), _PDF_CHUNK):
        budget.check()
        digits = carry + _PDF_NOT_HEX.sub(b"", raw[start : start + _PDF_CHUNK])
        even = len(digits) & ~1
        _pdf_grow(output, binascii.unhexlify(digits[:even]), budget)
        carry = digits[even:]
    if carry:
        _pdf_grow(output, binascii.unhexlify(carry + b"0"), budget)
    return bytes(output)


def _ascii85(raw: bytes, budget: Budget) -> bytes:
    """ASCII85Decode with an optional ``<~`` prefix; ``~`` ends the data, whitespace is skipped.

    ``z`` where a group starts is four zero bytes. As in pdf.js, any other byte in a group is a
    digit and a group's value wraps at 32 bits, so a malformed group does not hide what follows.
    A final group of n digits gives n - 1 bytes. ``z`` expands 5:4 against the encoded size, so
    output is capped like inflation.
    """
    budget.check()
    text = raw.translate(None, _PDF_WHITESPACE)
    if text.startswith(b"<~"):
        text = text[2:]
    end = text.find(b"~")
    if end >= 0:
        text = text[:end]
    output = bytearray()
    position = 0
    while True:
        budget.check()
        match = _PDF_A85_GROUPS.match(text, position)
        if match is None:
            break
        groups = match.group()
        position = match.end()
        piece = None
        if _PDF_A85_DIGITS.fullmatch(groups):
            try:
                piece = base64.a85decode(groups)
            except ValueError:
                piece = None
        _pdf_grow(output, _a85_groups(groups) if piece is None else piece, budget)
    tail = text[position:]
    if len(tail) > 1:
        value = _a85_value(tail.ljust(5, b"u"))
        _pdf_grow(output, value[: len(tail) - 1], budget)
    return bytes(output)


def _a85_groups(groups: bytes) -> bytes:
    """Whole groups, one at a time: the path for overflow, ``z`` inside a group, or odd bytes."""
    output = bytearray()
    index = 0
    while index < len(groups):
        if groups[index] == 0x7A:
            output += bytes(4)
            index += 1
        else:
            output += _a85_value(groups[index : index + 5])
            index += 5
    return bytes(output)


def _a85_value(group: bytes) -> bytes:
    value = 0
    for digit in group:
        value = value * 85 + digit - 0x21
    return (value & 0xFFFFFFFF).to_bytes(4, "big")


def _charge(output: bytearray, grown: int, budget: Budget) -> None:
    budget.expanded += grown
    if budget.expanded > MAX_EXTRACT_BYTES:
        raise ContentLimit("extracted size exceeds 500MB")
    if len(output) > MAX_FILE_BYTES:
        raise ContentLimit("pdf stream exceeds 100MB")


def _run_length(raw: bytes, budget: Budget) -> bytes | None:
    """RunLengthDecode (ISO 32000-1, 7.4.5): a length byte n below 128 copies the next n + 1
    bytes, one above 128 repeats the next byte 257 - n times, and 128 ends the data. A run cut
    off by the end of the stream is copied as far as it goes, as pdf.js and MuPDF do."""
    output = bytearray()
    index = 0
    size = len(raw)
    charged = 0
    steps = 0
    while index < size:
        steps += 1
        if steps & 0xFFFF == 0:
            budget.check()
        if len(output) - charged >= _CHARGE_BYTES:
            _charge(output, len(output) - charged, budget)
            charged = len(output)
        length = raw[index]
        if length == 128:
            break
        if length < 128:
            output += raw[index + 1 : index + 2 + length]
            index += length + 2
        else:
            if index + 1 >= size:
                break
            output += raw[index + 1 : index + 2] * (257 - length)
            index += 2
    _charge(output, len(output) - charged, budget)
    return bytes(output) or None


def _lzw(raw: bytes, early: int, budget: Budget) -> bytes | None:
    """LZWDecode (ISO 32000-1, 7.4.4): codes of 9 to 12 bits, 256 clears the table, 257 ends the
    data, and with ``early`` (EarlyChange, 1 by default) the width grows one code early. A code
    the table cannot have yet ends the data, keeping what came before it, as pdf.js does."""
    table: list[bytes] = [bytes((code,)) for code in range(256)] + [b"", b""]
    output = bytearray()
    width = 9
    previous: bytes | None = None
    bits = 0
    count = 0
    charged = 0
    for position, byte in enumerate(raw):
        if position & 0xFFFF == 0:
            budget.check()
        bits = (bits << 8) | byte
        count += 8
        while count >= width:
            count -= width
            code = (bits >> count) & ((1 << width) - 1)
            bits &= (1 << count) - 1
            if code == 256:
                del table[258:]
                width = 9
                previous = None
                continue
            if code == 257:
                _charge(output, len(output) - charged, budget)
                return bytes(output) or None
            if code < len(table):
                entry = table[code]
                if previous is not None and len(table) < 4096:
                    table.append(previous + entry[:1])
            elif code == len(table) and previous is not None and len(table) < 4096:
                entry = previous + previous[:1]
                table.append(entry)
            else:
                _charge(output, len(output) - charged, budget)
                return bytes(output) or None
            output += entry
            previous = entry
            if len(output) - charged >= _CHARGE_BYTES:
                _charge(output, len(output) - charged, budget)
                charged = len(output)
            if len(table) + early >= 1 << width and width < 12:
                width += 1
    _charge(output, len(output) - charged, budget)
    return bytes(output) or None


def _inflate(
    raw: bytes,
    budget: Budget,
    *,
    corrupt: Callable[[], None] | None = None,
    flate_size: Callable[[int], None] | None = None,
) -> bytes | None:
    """``raw`` inflated, or what of it inflated before an error. ``corrupt`` is called when
    the stream is corrupt or truncated. Only a complete stream reports its compressed size."""
    inflater = zlib.decompressobj()
    output = bytearray()
    cursor = 0
    try:
        while cursor < len(raw) or inflater.unconsumed_tail:
            budget.check()
            chunk = inflater.unconsumed_tail or raw[cursor : cursor + 64 * 1024]
            if not inflater.unconsumed_tail:
                cursor += len(chunk)
            piece = inflater.decompress(chunk, 64 * 1024)
            budget.expanded += len(piece)
            if budget.expanded > MAX_EXTRACT_BYTES:
                raise ContentLimit("extracted size exceeds 500MB")
            output.extend(piece)
            if len(output) > MAX_FILE_BYTES:
                raise ContentLimit("pdf stream exceeds 100MB")
            if inflater.eof:
                break
        output.extend(inflater.flush())
    except zlib.error:
        # A corrupt or truncated stream is not text the reader sees; the raw bytes were scanned.
        if corrupt is not None:
            corrupt()
        return bytes(output) or None
    if flate_size is not None and inflater.eof:
        flate_size(cursor - len(inflater.unused_data))
    return bytes(output)


def _derived(text: str, budget: Budget) -> bytes:
    budget.check()
    data = text.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ContentLimit("derived text exceeds 100MB")
    budget.expanded += len(data)
    if budget.expanded > MAX_EXTRACT_BYTES:
        raise ContentLimit("extracted size exceeds 500MB")
    return data
