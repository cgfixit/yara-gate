"""OpenDocument paragraph text, joined across the markup that splits it, and the text that
LibreOffice does not draw, on its own."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from yara_gate.content import (
    MAX_TEXT_PIECES,
    Budget,
    ContentLimit,
    XmlEntityLimit,
    _with_folded,
    plain_xml,
    unescape_html,
    utf8_xml,
    xml_text,
)

# The text namespace of OpenDocument 1.0 to 1.4 (OASIS, ISO/IEC 26300), which every producer
# writes. A part that declares neither it nor a name a reader takes for it (``_text_prefixes``)
# holds no paragraph: this is the format check, so a flat document (.fodt), a header in
# styles.xml, and an embedded object's content.xml are read like content.xml itself.
_ODF_NAMESPACE = b"urn:oasis:names:tc:opendocument:xmlns:"
_TEXT_NAMESPACE = _ODF_NAMESPACE + b"text:1.0"
# Every prefix the part binds to that namespace; no prefix is the default namespace. Producers
# write ``text``, but XML lets an author choose, so the prefix is read, not assumed.
_BINDING = re.compile(
    rb"""xmlns(?::([A-Za-z_][\w.-]{0,32}+))?\s*+=\s*+["']"""
    + re.escape(_TEXT_NAMESPACE)
    + rb"""["']"""
)
# A namespace declaration that may use another name for it. The value is only looked at, so one
# that quotes the start of a declaration does not swallow the real one after it.
_MAYBE_NAMED = re.compile(
    rb"""xmlns(?::[^\s=<>"'/]++)?\s*+=\s*+(?=["'][^"'<]*?(?:&|urn:oasis:names:tc:))"""
)
# Every attribute, whatever its name, so that what looks like one inside a value is skipped.
_ATTRIBUTE = re.compile(rb"""(?<=\s)([^\s=<>"'/]++)\s*+=\s*+(?:"([^"]*+)"|'([^']*+)')""")
# An OpenDocument namespace as LibreOffice 24.2 reads one: any committee name and any version
# 1.x (``SvXMLNamespaceMap::NormalizeOasisURN`` in xmloff/source/core/namespacemap.cxx).
_ODF_SPACE = re.compile(r"urn:oasis:names:tc:[^:]*+:xmlns:([a-z-]{1,32}):1\.[^:]++")
# pandoc 3.1 takes every name that begins so (``findID`` in Readers/ODT/Namespaces.hs).
_PANDOC_SPACE = re.compile(r"urn:oasis:names:tc:opendocument:xmlns:(text|office)")
# The rest of a declaration that names an OpenDocument namespace as producers do: the text one
# by its 1.0 name, and any other (``of:1.2``), which no reader takes for it.
_USUAL_NAME = re.compile(
    rb"""["']urn:oasis:names:tc:opendocument:xmlns:(?:text:1\.0|(?!text)[a-z0-9-]++:[0-9.]++)["']"""
)
# One tag (closing slash, prefix, local name, attributes) or character data, after
# ``plain_xml`` has removed comments, CDATA wrappers, and ">" from attribute values. Every
# quantifier is possessive, so a tag that never closes costs one attempt at its "<".
_TOKEN = re.compile(
    rb"<(/?)(?:([A-Za-z_][\w.-]{0,32}+):)?([A-Za-z_][\w.-]{0,64}+)([^<>]*+)>|([^<]++)"
)
_SPACE_COUNT = re.compile(rb"""(?:^|[\s:])c\s*+=\s*+["']([0-9]{1,9})["']""")
# White space in character data collapses to one space, and none is kept at the start of a
# paragraph (OpenDocument 1.2 part 1, 6.1.2). ``text:s`` is how a second space is written.
_WHITESPACE = re.compile(r"[ \t\r\n]+")
_PARAGRAPHS = frozenset({b"p", b"h"})
# The inline text elements whose content every reader shows in place.
_ALWAYS_SHOWN = frozenset({b"span", b"a"})
# Elements LibreOffice does not lay out in the line: the reading above a ruby base, a
# comment's author and date, and a frame's title and description. Text they show elsewhere
# stands in paragraphs of its own.
_NOT_IN_THE_LINE = frozenset({b"ruby-text", b"annotation", b"frame"})
# An embedded image's base64, which no reading of a paragraph holds.
_NEVER_TEXT = b"binary-data"
# Spaces one ``text:s`` may add. Its tag is longer than that, so the view never outgrows the part.
_MAX_SPACES = 16
# A UTF-8 byte order mark and white space, which may stand before a part's first tag.
_BEFORE_XML = b"\xef\xbb\xbf \t\r\n"
_MAX_NESTING = 64

# One stretch of a paragraph: its text, and whether it is written out (``text:s``, a tab, a
# line break) and so exempt from white-space collapsing.
_Chunk = tuple[str, bool]


@dataclass
class _Paragraph:
    """An open paragraph in the readings its markup allows.

    Readers agree on character data that stands in the paragraph itself, in a span, or in a
    link. They differ on every other element. pandoc drops one it does not read (a ruby
    base, a footnote mark, an element the schema does not define); LibreOffice shows the
    character data of any element it does not handle itself; a converter that strips tags
    shows all of it. ``minimal`` is the first reading, ``shown`` the second, ``every`` the
    third; the last two stay None until they differ. Reading only one would let another
    hide a word, or a break between two words.
    """

    minimal: list[_Chunk] = field(default_factory=list)
    shown: list[_Chunk] | None = None
    every: list[_Chunk] | None = None
    other: int = 0
    not_in_line: int = 0

    def add(self, chunk: _Chunk) -> None:
        if self.not_in_line:
            if self.every is None:
                self.every = list(self.minimal if self.shown is None else self.shown)
            self.every.append(chunk)
            return
        if self.every is not None:
            self.every.append(chunk)
        if self.other:
            if self.shown is None:
                self.shown = list(self.minimal)
            self.shown.append(chunk)
            return
        if self.shown is not None:
            self.shown.append(chunk)
        self.minimal.append(chunk)

    def enter(self, local: bytes, closing: bool) -> None:
        step = -1 if closing else 1
        self.other = max(0, self.other + step)
        if local in _NOT_IN_THE_LINE:
            self.not_in_line = max(0, self.not_in_line + step)


def _line(chunks: list[_Chunk]) -> tuple[str, bool]:
    """The chunks as a reader lays them out, and whether collapsing changed any of them."""
    parts: list[str] = []
    after_space = True
    changed = False
    for text, written_out in chunks:
        if written_out:
            parts.append(text)
            after_space = False
            continue
        collapsed = _WHITESPACE.sub(" ", text)
        if after_space and collapsed.startswith(" "):
            collapsed = collapsed[1:]
        changed = changed or collapsed != text
        if collapsed:
            parts.append(collapsed)
            after_space = collapsed.endswith(" ")
    return "".join(parts), changed


@dataclass(frozen=True)
class _TextPrefixes:
    """The prefixes a part binds to the text namespace, by who reads them so; b"" is the
    default namespace. ``written`` are bound to the 1.0 name wherever it stands."""

    written: frozenset[bytes] = frozenset()
    libreoffice: frozenset[bytes] = frozenset()
    pandoc: frozenset[bytes] = frozenset()

    def readings(self) -> list[frozenset[bytes]]:
        """Each set to read the part with. To a reader that does not know a name, an element
        under it is an unknown one, whose text it may show in place, so the sets are never
        merged: a paragraph under pandoc's name alone would part a line LibreOffice draws."""
        return [
            names for names in dict.fromkeys((self.written, self.libreoffice, self.pandoc)) if names
        ]


def _attribute_text(match: re.Match[bytes], budget: Budget) -> str:
    """An ``_ATTRIBUTE`` value as a parser gives it, its character references resolved."""
    value = match.group(2) if match.group(2) is not None else match.group(3)
    text = value.decode("utf-8", errors="replace")
    return unescape_html(text, budget) if "&" in text else text


def _text_prefixes(data: bytes, budget: Budget) -> _TextPrefixes:
    """The prefixes a part binds to the text namespace; none for what is no OpenDocument part.

    The 1.0 name, the one producers write, is looked for in the bytes. Any other is read from
    the tags left once ``plain_xml`` has resolved comments, CDATA sections, and entities.

    The caller holds the part to what the XML readers agree on, which leaves a page with a
    DOCTYPE and ``&nbsp;`` incomplete. So with a DOCTYPE another name counts only in a part
    that opens with an OpenDocument root (``office:document``, ``document-content``) or holds
    an ``office:body``, as LibreOffice and pandoc look for one, and has a paragraph under that
    name. A page that quotes a declaration has neither.
    """
    # A part is XML from its first byte. An uncompressed package holds the same namespace
    # in its own bytes; its content.xml is read as a member, not a second time from outside.
    if b"xmlns" not in data or data[:64].lstrip(_BEFORE_XML)[:1] != b"<":
        return _TextPrefixes()
    written: frozenset[bytes] = frozenset()
    if _TEXT_NAMESPACE in data:
        written = frozenset(match.group(1) or b"" for match in _BINDING.finditer(data))
    if not _names_another(data, budget):
        return _TextPrefixes(written, written, written)
    try:
        plain = plain_xml(data, budget)
    except XmlEntityLimit:
        # Not known to be an OpenDocument part yet; the caller's strict reading ends one that is.
        plain = plain_xml(data, budget, expand=False)
    libreoffice, pandoc = set(written), set(written)
    offices: set[bytes] = set()
    root = document = paragraph = False
    for count, match in enumerate(_TOKEN.finditer(plain)):
        if count % 4096 == 0:
            budget.check()
        local = match.group(3)
        if local is None or match.group(1):
            continue
        if b"xmlns" in match.group(4):
            for attribute in _ATTRIBUTE.finditer(match.group(4)):
                name = attribute.group(1)
                if name != b"xmlns" and not name.startswith(b"xmlns:"):
                    continue
                uri = _attribute_text(attribute, budget)
                own, theirs = _ODF_SPACE.fullmatch(uri), _PANDOC_SPACE.match(uri)
                if own is not None and own.group(1) == "text":
                    libreoffice.add(name[6:])
                if theirs is not None and theirs.group(1) == "text":
                    pandoc.add(name[6:])
                if "office" in (own and own.group(1), theirs and theirs.group(1)):
                    offices.add(name[6:])
        prefix = match.group(2) or b""
        if not root:
            root = True
            document = local.startswith(b"document")
        document = document or (local == b"body" and prefix in offices)
        paragraph = paragraph or (
            local in _PARAGRAPHS and (prefix in libreoffice or prefix in pandoc)
        )
    if not written and b"<!DOCTYPE" in data and not (document and paragraph):
        return _TextPrefixes()
    return _TextPrefixes(written, frozenset(libreoffice), frozenset(pandoc))


def _names_another(data: bytes, budget: Budget) -> bool:
    """Whether a declaration may use a name other than the ones every part of an office suite
    uses, so that its tags have to be read. Every such part ends here."""
    for count, match in enumerate(_MAYBE_NAMED.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        if _USUAL_NAME.match(data, match.end()) is None:
            return True
    return False


def odf_text_views(data: bytes, budget: Budget) -> Iterator[tuple[str, bytes]]:
    """Join the text of each OpenDocument paragraph into one ``odf-text`` view.

    A paragraph or heading (``text:p``, ``text:h``) is one line. Inline markup inside it
    joins: a span, a link, a comment, and a CDATA section leave the words adjacent,
    ``text:s`` is its spaces, ``text:tab`` a tab, and ``text:line-break`` a line break. A
    paragraph nested in another (a footnote body, a comment, a text box) is a line of its
    own between blank lines, and a blank line follows each table cell, so two cells never
    form one phrase. A paragraph holding an element that readers treat differently is read
    each way (see ``_Paragraph``); the further readings follow the part's lines.

    One linear pass over the tokens for each set of prefixes readers take for the text
    namespace, which is one set unless a part names it in a way they differ on. No XML parser
    runs; ``plain_xml`` first removes what one would, and nothing external is read. A prefix
    is matched by its name, so one bound to two namespaces in a part is read as the text
    namespace throughout. A part with fewer than two stretches of text is left
    to the raw and HTML-unescaped views of the member.
    """
    data = utf8_xml(data)
    readings = _text_prefixes(data, budget).readings()
    if not readings:
        return
    data = plain_xml(data, budget, strict=True)
    for prefixes in readings:
        yield from _paragraph_views(data, prefixes, budget)


def _paragraph_views(
    data: bytes, prefixes: frozenset[bytes], budget: Budget
) -> Iterator[tuple[str, bytes]]:
    """``odf_text_views`` for a part ``plain_xml`` has been over and one reader's prefixes."""
    lines: list[str] = []
    alternates: list[str] = []
    enclosing: list[_Paragraph] = []
    paragraph: _Paragraph | None = None
    never_text = 0
    stretches = 0
    collapsed_any = False

    def close_paragraph(closed: _Paragraph) -> None:
        nonlocal paragraph, stretches, collapsed_any
        paragraph = enclosing.pop() if enclosing else None
        line, changed = _line(closed.minimal)
        stretches += len(closed.minimal)
        collapsed_any = collapsed_any or changed
        if paragraph is None:
            lines.append(line + "\n")
        elif line.strip():
            lines.append("\n" + line + "\n\n")
        seen = {line}
        for chunks in (closed.shown, closed.every):
            if chunks is None:
                continue
            other, _ = _line(chunks)
            if other not in seen and other.strip():
                seen.add(other)
                stretches += 2
                alternates.append("\n" + other + "\n")

    for count, match in enumerate(_TOKEN.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        text = match.group(5)
        if text is not None:
            if paragraph is not None and not never_text:
                text, joined = xml_text(text)
                # Text that markup had split is not contiguous in the raw bytes.
                collapsed_any = collapsed_any or joined
                piece = unescape_html(text.decode("utf-8", errors="replace"), budget)
                paragraph.add((piece, False))
            continue
        local = match.group(3)
        closing = bool(match.group(1))
        empty = match.group(4).endswith(b"/")
        in_text = (match.group(2) or b"") in prefixes
        if local == _NEVER_TEXT:
            if not empty:
                never_text = max(0, never_text - 1) if closing else never_text + 1
        elif in_text and local in _PARAGRAPHS:
            if closing:
                if paragraph is not None:
                    close_paragraph(paragraph)
            elif empty:
                if paragraph is None:
                    lines.append("\n")
            else:
                if paragraph is not None:
                    if len(enclosing) >= _MAX_NESTING:
                        raise ContentLimit("odf paragraph nesting exceeds 64")
                    enclosing.append(paragraph)
                paragraph = _Paragraph()
        elif paragraph is None:
            if closing and not in_text and local == b"table-cell":
                lines.append("\n")
        elif empty:
            if not in_text:
                continue
            if local == b"s":
                found = _SPACE_COUNT.search(match.group(4))
                spaces = min(int(found.group(1)) if found else 1, _MAX_SPACES)
                paragraph.add((" " * spaces, True))
            elif local == b"tab":
                paragraph.add(("\t", True))
            elif local == b"line-break":
                paragraph.add(("\n", True))
        elif not (in_text and local in _ALWAYS_SHOWN):
            paragraph.enter(local, closing)
    while paragraph is not None:
        # The part ended inside a paragraph: its words are still text some reader shows.
        close_paragraph(paragraph)
    if stretches >= 2 or collapsed_any:
        yield from _with_folded("odf-text", "".join(lines + alternates), budget)


# --- Text LibreOffice does not draw -------------------------------------------------------

# ``_TOKEN`` with a ``>`` allowed inside a quoted attribute value, as XML allows it.
_HIDDEN_TOKEN = re.compile(
    rb"<(/?)(?:([A-Za-z_][\w.-]{0,32}+):)?([A-Za-z_][\w.-]{0,64}+)"
    rb"""((?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+|[^<>]*+)>|([^<]++)"""
)
_CHARACTER_STYLES = frozenset({"span", "a"})
# The text elements every reader lays out alike. Any other one inside hidden text is read each
# way, as ``_Paragraph`` reads it: a footnote or an unknown element may part two words.
_STRUCTURE = frozenset({"p", "h", "span", "a", "section", "list", "list-item", "list-header"})
_CELLS = frozenset({"table-cell", "covered-table-cell"})
# Where a frame or shape stays in a hidden section: anywhere but on the page itself. Outside
# one, only an object in the line (``as-char``) is always hidden with the text around it.
_ANCHORED_IN_TEXT = frozenset({"", "paragraph", "char"})
# A link's tag, for ``_nests_links``. A ">" in a value ends the match early, which can only
# count a link as open for longer.
_LINK_TAG = re.compile(rb"<(/?)(?:[A-Za-z_][\w.-]{0,32}+:)?a(?=[\s/>])([^<>]*+)")
# Changes of state, and changes of what a prefix is bound to, one part may nest.
_MAX_STATES = 1024
# Shown characters no one sees: they do not part two hidden words.
_ZERO_WIDTH = re.compile("[\u00ad\u200b-\u200f\u2060\ufeff]+")

# Whether text is drawn, by what the part itself settles. The last two are hidden as well: by a
# "none" an automatic style sets itself, and there by a span whose own "none" only repeats that
# one over a named parent that may show the text.
_SHOWN, _HIDDEN, _SECTION, _OWN, _REPEATED = range(5)


@dataclass
class _Style:
    """A style's own ``text:display`` or slide visibility, None when it sets neither."""

    family: str
    hides: bool | None = None
    parent: str = ""


class _Styles:
    """The styles one part defines, found as LibreOffice 24.2 finds them.

    The first definition of a name counts, in the automatic styles before the named ones. A
    parent is a named style, and so is a link's (``named_only``). ``hides`` is None for text
    that keeps the state around it.
    A name this part does not define may be defined in ``styles.xml`` and show the text, so
    it hides nothing (``False``).
    """

    def __init__(self) -> None:
        self.automatic: dict[tuple[str, str], _Style] = {}
        self.named: dict[tuple[str, str], _Style] = {}
        self._inherited: dict[tuple[str, str], bool | None] = {}

    def hides(self, family: str, name: str, *, named_only: bool = False) -> bool | None:
        style = None if named_only else self.automatic.get((family, name))
        if style is None:
            return self._named(family, name)
        if style.hides is not None or not style.parent:
            return style.hides
        return self._named(family, style.parent)

    def sets_none(self, family: str, name: str) -> bool:
        """Whether an automatic style hides the text itself, whatever its parent says."""
        style = self.automatic.get((family, name))
        return style is not None and style.hides is True

    def hides_over_shown(self, family: str, name: str) -> bool:
        """``sets_none``, over a parent that shows the text or that this part does not define."""
        style = self.automatic.get((family, name))
        return (
            style is not None
            and style.hides is True
            and bool(style.parent)
            and self._named(family, style.parent) is False
        )

    def hides_slide(self, name: str) -> bool:
        """A slide reads its own automatic style and no other."""
        return self.sets_none("drawing-page", name)

    def _named(self, family: str, name: str) -> bool | None:
        """What a named style or its nearest parent sets; each name is resolved once."""
        followed: list[tuple[str, str]] = []
        answer: bool | None = False
        while (family, name) not in self._inherited:
            # A chain that returns to itself ends here, and hides nothing.
            self._inherited[(family, name)] = False
            followed.append((family, name))
            style = self.named.get((family, name))
            if style is None:
                break
            if style.hides is not None or not style.parent:
                answer = style.hides
                break
            name = style.parent
        else:
            answer = self._inherited[(family, name)]
        self._inherited.update(dict.fromkeys(followed, answer))
        return answer


@dataclass
class _Line:
    """An open paragraph of a text document: what a claim inside it may depend on.

    Each number is the depth of the outermost such element that is open, 0 for none: ``shows``
    a span or link whose style shows, ``hides`` a span whose style hides, ``link`` a link, and
    ``other`` one that is neither, such as a comment, whose text is not the paragraph's own.
    ``held`` is the depth of a span whose text is held back until the paragraph has text
    outside it, or ends, and ``inside`` whether that span is still open.
    """

    depth: int
    shows: int = 0
    hides: int = 0
    link: int = 0
    other: int = 0
    held: int = 0
    inside: bool = False
    has_text: bool = False

    def leave(self, depth: int) -> None:
        """The element at this depth ends."""
        self.shows = 0 if self.shows == depth else self.shows
        self.hides = 0 if self.hides == depth else self.hides
        self.link = 0 if self.link == depth else self.link
        self.other = 0 if self.other == depth else self.other
        self.inside = self.inside and self.held != depth


class _HiddenPieces:
    """The hidden stretches of a part, each in the readings ``_Paragraph`` keeps.

    Between ``hold`` and ``release`` nothing is added: what comes is kept in order, and then
    added or dropped as one.
    """

    def __init__(self) -> None:
        # In order; a piece whose text came before is the same piece to a rule.
        self.pieces: dict[str, None] = {}
        self._open = _Paragraph()
        self.holds_text = False
        # One list for each span held back, the inner ones in paragraphs inside the outer one.
        self._held: list[list[_Chunk | tuple[bytes, bool] | None]] = []

    def hold(self) -> None:
        self._held.append([])

    def release(self, *, hidden: bool) -> None:
        """Add what the last ``hold`` kept back, or drop it as text a person sees."""
        kept = self._held.pop()
        if not hidden:
            self.cut()
        elif self._held:
            self._held[-1].extend(kept)
        else:
            for item in kept:
                if item is None:
                    self.cut()
                elif isinstance(item[0], str):
                    self.add((item[0], item[1]))
                else:
                    self.enter(item[0], item[1])

    def add(self, chunk: _Chunk) -> None:
        self.holds_text = self.holds_text or bool(chunk[0].strip())
        if self._held:
            self._held[-1].append(chunk)
        else:
            self._open.add(chunk)

    def enter(self, local: bytes, closing: bool) -> None:
        if self._held:
            self._held[-1].append((local, closing))
        else:
            self._open.enter(local, closing)

    def cut(self) -> None:
        """End the piece: text a person sees, a cell, a frame, or a slide's end stands here."""
        if self._held:
            self._held[-1].append(None)
        elif self.holds_text:
            readings = (self._open.minimal, self._open.shown, self._open.every)
            texts = dict.fromkeys(_line(chunks)[0].strip() for chunks in readings if chunks)
            self.pieces.update((text, None) for text in texts if text)
            if len(self.pieces) > MAX_TEXT_PIECES:
                raise ContentLimit(f"text pieces exceed {MAX_TEXT_PIECES}")
        if not self._held:
            self._open = _Paragraph(other=self._open.other, not_in_line=self._open.not_in_line)
        self.holds_text = False


def _nests_links(data: bytes) -> bool:
    """Whether a link stands inside a link, which OpenDocument does not allow.

    LibreOffice then ends the outer one, and may draw text on either side of the inner.
    """
    depth = 0
    for match in _LINK_TAG.finditer(data):
        if match.group(1):
            depth = max(0, depth - 1)
        elif not match.group(2).endswith(b"/"):
            depth += 1
            if depth > 1:
                return True
    return False


def odf_hidden_texts(data: bytes, budget: Budget) -> list[str]:
    """The text of an OpenDocument part that LibreOffice does not draw, one piece per stretch.

    In a text document (``office:text``): a section with ``text:display="none"``, and a
    paragraph, heading, span, or link whose style sets ``text:display="none"``, unless a style
    inside it sets another value. A paragraph, or a span, and a span in it may both set "none" in
    their own automatic styles. Where the inner style has a named parent that shows the text, or
    that this part does not define, LibreOffice draws some styled spans inside the inner span,
    so none of them is claimed. Nor is a styled span inside a hidden one where the two hold all
    the text of their paragraph, a "none" from a named style inside a span or link that shows,
    or anything in a link where the part nests one link in another. In a presentation: a slide
    whose style sets ``presentation:visibility="hidden"``. Calc, Impress, and Draw ignore
    ``text:display`` and draw the text, so nothing else is claimed there.

    A claim rests on what this part settles. A style only ``styles.xml`` defines, a
    condition (``text:display="condition"``, ``text:hidden-text``, ``text:hidden-paragraph``),
    a comment, a drawn shape's own styles, and a frame outside the line of hidden text are
    not claimed; ``docs/research/probe_odf_hidden_reader.py`` holds each against
    LibreOffice. White or very small text, and page headers and footers, are not claimed.

    A piece ends at shown text a person can see, at a table cell, and at a frame, shape, or
    slide; a paragraph end inside it is a line break. So halves on both sides of a shown word
    are never joined. Each distinct piece is given once.
    """
    data = utf8_xml(data)
    # The parts ``odf_text_views`` reads, and no other: a page that only names the namespace
    # is not held to what the XML readers agree on.
    if not _text_prefixes(data, budget).libreoffice:
        return []
    data = plain_xml(data, budget, strict=True)
    if b"display" not in data and b"visibility" not in data:
        return []
    # The OpenDocument namespace each prefix is bound to here, "" for any other, and what each
    # element that changed one has to give back, with that element's depth.
    spaces: dict[str, str] = {}
    scopes: list[tuple[int, dict[str, str]]] = []

    def attributes(raw: bytes, *, bindings: bool = False, first: bool = False) -> dict[str, str]:
        """The OpenDocument attributes of a tag, or the namespaces it binds prefixes to.

        One attribute may stand twice under two names of its namespace. LibreOffice uses the
        last, and on a span the ``first``."""
        found: dict[str, str] = {}
        for match in _ATTRIBUTE.finditer(raw):
            prefix, _, local = match.group(1).decode("utf-8", errors="replace").rpartition(":")
            binds = prefix == "xmlns" or (not prefix and local == "xmlns")
            if binds != bindings or not (binds or (prefix and spaces.get(prefix))):
                continue
            text = _attribute_text(match, budget)
            if binds:
                space = _ODF_SPACE.fullmatch(text)
                found.setdefault(local if prefix else "", space.group(1) if space else "")
            elif not first or f"{spaces[prefix]}:{local}" not in found:
                found[f"{spaces[prefix]}:{local}"] = text
        return found

    def bind(raw: bytes, level: int) -> None:
        """Bind the prefixes a start tag declares, for that element and what it holds."""
        new = attributes(raw, bindings=True)
        old = {name: spaces.get(name, "") for name in new if spaces.get(name, "") != new[name]}
        if old:
            if len(scopes) >= _MAX_STATES:
                raise ContentLimit(f"odf hidden text nesting exceeds {_MAX_STATES}")
            scopes.append((level, old))
            spaces.update(new)

    styles = _Styles()
    table: dict[tuple[str, str], _Style] | None = None
    style: _Style | None = None
    pieces = _HiddenPieces()
    lines: list[_Line] = []
    nested_links = _nests_links(data)
    # Elements open, the state of the text here, and the states to return to with the depth
    # of the element that changed each.
    depth = 0
    state = _SHOWN
    returns: list[tuple[int, int, int]] = []
    # The depth of the element inside which no style is read: a comment, a drawn shape, or
    # text shown again inside hidden text.
    fixed = 0
    # The kind of document whose body is open: "text", "presentation", or none.
    body = ""
    never_text = 0

    def change(new: int, *, fix: bool = False) -> None:
        nonlocal state, fixed
        if new == state and not (fix and not fixed):
            return
        if len(returns) >= _MAX_STATES:
            raise ContentLimit(f"odf hidden text nesting exceeds {_MAX_STATES}")
        returns.append((depth, state, fixed))
        state = new
        if fix:
            fixed = fixed or depth

    for count, match in enumerate(_HIDDEN_TOKEN.finditer(data)):
        if count % 4096 == 0:
            budget.check()
        text = match.group(5)
        if text is not None:
            if not body or never_text:
                continue
            line = lines[-1] if lines else None
            if line and not (line.has_text or line.other or line.inside):
                # White space may be collapsed away, so it does not count.
                shown = xml_text(text)[0].decode("utf-8", errors="replace")
                if unescape_html(shown, budget).strip():
                    line.has_text = True
                    if line.held:
                        line.held = 0
                        pieces.release(hidden=True)
            if state != _SHOWN or pieces.holds_text:
                piece = unescape_html(xml_text(text)[0].decode("utf-8", errors="replace"), budget)
                if state == _SHOWN:
                    piece = _ZERO_WIDTH.sub("", piece)
                    if piece.strip():
                        pieces.cut()
                        continue
                pieces.add((piece, False))
            continue
        raw = match.group(4)
        # An element's bindings end with it; its own end tag, read at its depth, still has them.
        while scopes and scopes[-1][0] > depth:
            spaces.update(scopes.pop()[1])
        if b"xmlns" in raw and not match.group(1):
            bind(raw, depth + 1)
        space = spaces.get((match.group(2) or b"").decode("ascii"), "")
        local = match.group(3).decode("ascii", errors="replace")
        empty = raw.endswith(b"/")
        read_each_way = state != _SHOWN and not (
            space in ("drawing", "table") or (space == "text" and local in _STRUCTURE)
        )
        if body and not empty and space == "drawing":
            pieces.cut()
        if match.group(1):
            if lines:
                lines[-1].leave(depth)
                if lines[-1].depth >= depth and lines.pop().held:
                    # The held span is all the text of its paragraph.
                    pieces.release(hidden=False)
            if body:
                if local == "binary-data":
                    never_text = max(0, never_text - 1)
                elif space == "text" and local in ("p", "h") and pieces.holds_text:
                    pieces.add(("\n", True))
                elif space == "table" and local in _CELLS:
                    pieces.cut()
                elif read_each_way:
                    pieces.enter(match.group(3), True)
            if space == "style" and local == "style":
                style = None
            elif space == "office" and local in ("automatic-styles", "styles"):
                table = None
            elif space == "office" and local == body and not fixed:
                body = ""
            while returns and returns[-1][0] >= depth:
                _, state, fixed = returns.pop()
            depth = max(0, depth - 1)
            continue
        depth += not empty
        if body == "text" and not empty:
            if space == "text" and local in ("p", "h"):
                lines.append(_Line(depth))
            elif lines and not (space == "text" and local in _CHARACTER_STYLES):
                lines[-1].other = lines[-1].other or depth
        if table is not None:
            if space == "style" and local == "style":
                values = attributes(raw)
                family, name = values.get("style:family", ""), values.get("style:name", "")
                style = _Style(family, parent=values.get("style:parent-style-name", ""))
                table.setdefault((family, name), style)
                style = None if empty else style
            elif style is not None and space == "style":
                if local == "text-properties" and style.family in ("text", "paragraph"):
                    if (value := attributes(raw).get("text:display")) is not None:
                        style.hides = value == "none"
                elif local == "drawing-page-properties" and style.family == "drawing-page":
                    if (value := attributes(raw).get("presentation:visibility")) is not None:
                        style.hides = value == "hidden"
        elif not body:
            if empty or space != "office":
                continue
            if local == "automatic-styles":
                table = styles.automatic
            elif local == "styles":
                table = styles.named
            elif local in ("text", "presentation"):
                body = local
        elif empty:
            if space != "text" or local not in ("s", "tab", "line-break"):
                continue
            if state != _SHOWN or pieces.holds_text:
                pieces.add(({"s": " ", "tab": "\t"}.get(local, "\n"), True))
        elif local == "binary-data":
            never_text += 1
        elif body == "presentation":
            if space == "drawing" and local == "page":
                name = attributes(raw).get("drawing:style-name", "")
                change(_SECTION if styles.hides_slide(name) else _SHOWN, fix=True)
            elif space == "presentation" and local == "notes":
                change(_SHOWN, fix=True)
            elif read_each_way:
                pieces.enter(match.group(3), False)
        elif space == "office" and local == "annotation":
            change(_SHOWN, fix=True)
        elif fixed:
            if read_each_way:
                pieces.enter(match.group(3), False)
        elif space == "drawing" and local not in ("text-box", "a"):
            anchor = attributes(raw).get("text:anchor-type", "")
            if anchor != "as-char":
                keep = state == _SECTION and anchor in _ANCHORED_IN_TEXT
                change(_SECTION if keep else _SHOWN, fix=local != "frame")
            elif local != "frame":
                change(state, fix=True)
        elif space == "text" and local == "section" and state != _SECTION:
            if attributes(raw).get("text:display") == "none":
                change(_SECTION)
        elif space == "text" and local in ("p", "h", "span", "a"):
            if state == _SECTION:
                continue
            family = "text" if local in _CHARACTER_STYLES else "paragraph"
            values = attributes(raw, first=local == "span")
            # LibreOffice reads the style a condition chose over the paragraph's own.
            chosen = values.get("text:cond-style-name", "") if family == "paragraph" else ""
            name = chosen or values.get("text:style-name", "")
            # A link that names no style takes the document's link style, which is a named one.
            link = local == "a"
            hides = styles.hides(family, name, named_only=link) if name or link else None
            line = lines[-1] if lines else None
            own = not link and styles.sets_none(family, name)
            if (
                (state == _REPEATED and name and not link)
                # LibreOffice applies a link's style and a span's in an order of its own.
                or (hides and not own and family == "text" and line is not None and line.shows)
            ):
                hides = False
            if link and line is not None:
                line.link = line.link or depth
            if nested_links and hides and family == "text" and line is not None and line.link:
                hides = False
            if family == "text" and line is not None:
                if hides:
                    line.hides = line.hides or (0 if link else depth)
                elif hides is False:
                    line.shows = line.shows or depth
                elif name and not link and line.hides and not (line.held or line.has_text):
                    line.held, line.inside = depth, True
                    pieces.hold()
            if hides is not None:
                new = _SHOWN
                if hides and family == "text" and state in (_OWN, _REPEATED):
                    repeats = not link and styles.hides_over_shown(family, name)
                    new = _REPEATED if repeats else state
                elif hides:
                    # A span that is the whole of its paragraph counts as the paragraph's own
                    # style does. That is known only at its end, so every span is taken as one.
                    new = _OWN if own else _HIDDEN
                # Text shown again inside hidden text is shown to its end: LibreOffice drops a
                # nested "none" that only repeats what the paragraph's own style says.
                change(new, fix=state != _SHOWN and not hides)
        elif read_each_way:
            pieces.enter(match.group(3), False)
    for line in lines:
        # The part ended inside a paragraph, so what follows its held text is not known.
        if line.held:
            pieces.release(hidden=True)
    pieces.cut()
    return list(pieces.pieces)
