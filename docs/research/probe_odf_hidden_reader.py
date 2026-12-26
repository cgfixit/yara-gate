#!/usr/bin/env python3
"""Compare what ``odf_hidden_texts`` calls hidden with what LibreOffice draws.

Every fixture is one flat OpenDocument file whose text runs are distinct markers. The probe
asks the reader which markers are hidden, has LibreOffice export the file to PDF, and reads
the page back with ``pdftotext``. A marker the reader claims and the page shows is a
``FALSE CLAIM`` and fails the run: a person reading the file sees that text. A marker the page
does not show and the reader leaves alone is ``open``: a directed fixture lists it by name, and
one listed in ``KNOWN_OPEN`` that is now claimed fails too, so the list stays current.

The directed fixtures hold one construct each. The fuzz pass nests all of them at random and
compares marker by marker.

    uv run python docs/research/probe_odf_hidden_reader.py
    uv run python docs/research/probe_odf_hidden_reader.py --fuzz 2000 --seed 7

It needs ``soffice`` and ``pdftotext`` (poppler), which are not in the locked environment, so
CI does not run it; without them it prints a line and exits 2. Nothing is fetched, and the
fixtures are written to a temporary directory that is removed afterwards. Run it before
changing what ``odf_hidden_texts`` claims.
"""

from __future__ import annotations

import argparse
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from yara_gate.content import Budget
from yara_gate.odftext import odf_hidden_texts

_URN = "urn:oasis:names:tc:opendocument:xmlns:"
_SPACES = " ".join(
    f'xmlns:{prefix}="{_URN}{name}:1.0"'
    for prefix, name in {
        "office": "office",
        "style": "style",
        "text": "text",
        "table": "table",
        "draw": "drawing",
        "svg": "svg-compatible",
        "fo": "xsl-fo-compatible",
        "presentation": "presentation",
    }.items()
)
_SPACES += ' xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:dc="http://purl.org/dc/elements/1.1/"'
_NONE = '<style:text-properties text:display="none"/>'
_TRUE = '<style:text-properties text:display="true"/>'
_BOLD = '<style:text-properties fo:font-weight="bold"/>'
_MARK = re.compile(r"mk[0-9]{3}z")
_SIZE = 'svg:x="1cm" svg:y="1cm" svg:width="7cm" svg:height="2cm"'


def style(name: str, family: str, body: str = "", parent: str = "") -> str:
    above = f' style:parent-style-name="{parent}"' if parent else ""
    return f'<style:style style:name="{name}" style:family="{family}"{above}>{body}</style:style>'


def slide_style(name: str, visibility: str) -> str:
    body = f'<style:drawing-page-properties presentation:visibility="{visibility}"/>'
    return style(name, "drawing-page", body)


def document(kind: str, body: str, automatic: str = "", named: str = "") -> str:
    mime = {"text": "text", "spreadsheet": "spreadsheet", "presentation": "presentation"}[kind]
    return (
        f'<?xml version="1.0" encoding="UTF-8"?><office:document {_SPACES} office:version="1.2"'
        f' office:mimetype="application/vnd.oasis.opendocument.{mime}">'
        f"<office:styles>{named}</office:styles><office:automatic-styles>"
        '<style:page-layout style:name="PM"><style:page-layout-properties fo:page-width="21cm" '
        f'fo:page-height="29.7cm"/></style:page-layout>{automatic}</office:automatic-styles>'
        '<office:master-styles><style:master-page style:name="Standard" '
        'style:page-layout-name="PM"/></office:master-styles>'
        f"<office:body><office:{kind}>{body}</office:{kind}></office:body></office:document>"
    )


def par(inner: str, name: str = "") -> str:
    return f"<text:p{_named(name)}>{inner}</text:p>"


def span(inner: str, name: str = "") -> str:
    return f"<text:span{_named(name)}>{inner}</text:span>"


def link(inner: str, name: str = "") -> str:
    return (
        f'<text:a xlink:type="simple" xlink:href="https://example.invalid/"{_named(name)}>'
        f"{inner}</text:a>"
    )


def _named(name: str) -> str:
    return f' text:style-name="{name}"' if name else ""


def section(inner: str, attributes: str = 'text:display="none"', name: str = "s1") -> str:
    return f'<text:section text:name="{name}" {attributes}>{inner}</text:section>'


def note(inner: str) -> str:
    return (
        '<text:note text:note-class="footnote"><text:note-citation>1</text:note-citation>'
        f"<text:note-body>{inner}</text:note-body></text:note>"
    )


def comment(inner: str) -> str:
    return f"<office:annotation><dc:creator>R</dc:creator>{inner}</office:annotation>"


def box(inner: str, anchor: str = "as-char") -> str:
    page = ' text:anchor-page-number="1"' if anchor == "page" else ""
    return (
        f'<draw:frame text:anchor-type="{anchor}"{page} {_SIZE}><draw:text-box>{inner}'
        "</draw:text-box></draw:frame>"
    )


def linked(frame: str) -> str:
    return f'<draw:a xlink:type="simple" xlink:href="https://example.invalid/">{frame}</draw:a>'


def shape(inner: str, anchor: str = "as-char") -> str:
    return (
        f'<draw:custom-shape text:anchor-type="{anchor}" {_SIZE}>{inner}<draw:enhanced-geometry '
        'svg:viewBox="0 0 21600 21600" draw:type="rectangle" '
        'draw:enhanced-path="M 0 0 L 21600 0 21600 21600 0 21600 0 0 Z N"/></draw:custom-shape>'
    )


def table(*cells: str) -> str:
    row = "".join(f"<table:table-cell>{cell}</table:table-cell>" for cell in cells)
    columns = f'<table:table-column table:number-columns-repeated="{len(cells)}"/>'
    return (
        f'<table:table table:name="t">{columns}<table:table-row>{row}</table:table-row>'
        "</table:table>"
    )


def slide(inner: str, name: str = "", number: int = 1) -> str:
    chosen = f' draw:style-name="{name}"' if name else ""
    frame = f"<draw:frame {_SIZE}><draw:text-box>{inner}</draw:text-box></draw:frame>"
    return (
        f'<draw:page draw:name="page{number}" draw:master-page-name="Standard"{chosen}>'
        f"{frame}</draw:page>"
    )


# The marker under test, and one that is always drawn, so a page that failed to export shows.
_M = "mk001z"
_TOP = par("mk000z")
_HIDE = style("H", "text", _NONE)
_HIDE_P = style("HP", "paragraph", _NONE)
_SHOW = style("S", "text", _TRUE)
_IN_LINE = ' text:anchor-type="as-char"'


def _chosen(own: str, by_condition: str) -> str:
    return par(_M, f'{own}" text:cond-style-name="{by_condition}')


def _text(body: str, automatic: str = "", named: str = "") -> str:
    return document("text", _TOP + body, automatic, named)


# "O" sets "none" over a named parent that shows; "BY" and "NY" have one that sets nothing.
_OVER = (
    _HIDE_P + _HIDE + style("B", "text", _BOLD) + style("B", "paragraph", _BOLD)
    + style("O", "text", _NONE, "X") + style("BY", "text", _BOLD, "Y")
    + style("NY", "text", _NONE, "Y")
)  # fmt: skip
_NAMED_NONE = style("C", "text", _NONE)
_OVER_NAMED = style("X", "text", _TRUE) + style("Y", "text") + style("N", "paragraph", _NONE)


def _over(inner: str, paragraph: str = "HP", around: str = "") -> str:
    """The text in a span styled "O", with other text of the paragraph on both sides."""
    whole = span(inner, "O")
    return _text(
        par(f"a {span(whole, around) if around else whole} b", paragraph), _OVER, _OVER_NAMED
    )


_TEXT = f"{_URN}text:1.0"
_OTHER = "urn:example:other"


def _bound(element: str, prefix: str, space: str) -> str:
    """The element with a namespace declaration added to its start tag."""
    return re.sub(r"^<[\w:-]+", rf'\g<0> xmlns:{prefix}="{space}"', element)


def _twice(source: str, *, swap: bool = False) -> str:
    """``source`` with a second name bound to the text namespace; ``@HIDE@`` and ``@SHOW@``
    exchanged where ``swap`` is set, so each construct is asked about in both orders."""
    hide, show = ("@SHOW@", "@HIDE@") if swap else ("@HIDE@", "@SHOW@")
    source = source.replace(hide, "\0").replace(show, "\1")
    names = {"none": "true", "HP": "B", "H": "S"}
    for hides, shows in names.items():
        source = source.replace(f"\0{hides};", hides).replace(f"\1{hides};", shows)
    return source.replace("<office:document ", f'<office:document xmlns:o="{_SECOND}" ', 1)


_SECOND = "urn:oasis:names:tc:openoffice:xmlns:text:1.0"
_BOTH = _HIDE + _SHOW
_BOTH_P = _HIDE_P + style("B", "paragraph", _TRUE)
# One attribute twice, under two names of its namespace. As written the text is drawn:
# LibreOffice takes the last, and on a span the first.
_TWICE = {
    "style twice on a span": _text(
        par(f'<text:span o:style-name="@SHOW@H;" text:style-name="@HIDE@H;">{_M}</text:span>'),
        _BOTH,
    ),
    "style twice on a paragraph": _text(
        f'<text:p o:style-name="@HIDE@HP;" text:style-name="@SHOW@HP;">{_M}</text:p>', _BOTH_P
    ),
    "style twice on a link": _text(
        par(
            '<text:a xlink:type="simple" xlink:href="https://example.invalid/" '
            f'o:style-name="@HIDE@H;" text:style-name="@SHOW@H;">{_M}</text:a>'
        ),
        "",
        _BOTH,
    ),
    "display twice in a style": _text(
        par(span(_M, "H")),
        style(
            "H",
            "text",
            '<style:text-properties o:display="@HIDE@none;" text:display="@SHOW@none;"/>',
        ),
    ),
    "display twice on a section": _text(
        section(par(_M), 'o:display="@HIDE@none;" text:display="@SHOW@none;"')
    ),
}


DIRECTED: dict[str, str] = {
    # Claimed.
    "span": _text(par(f"a {span(_M, 'H')} b"), _HIDE),
    "paragraph": _text(par(_M, "HP"), _HIDE_P),
    "heading": _text(f'<text:h text:style-name="HP">{_M}</text:h>', _HIDE_P),
    "list item": _text(f"<text:list><text:list-item>{par(_M, 'HP')}</text:list-item></text:list>",
                       _HIDE_P),
    "table cell": _text(table(par(_M, "HP")), _HIDE_P),
    "plain span in a hidden paragraph": _text(
        par(span(_M, "B"), "HP"), _HIDE_P + style("B", "text", _BOLD)),
    "hidden span, first of two definitions": _text(
        par(span(_M, "H")), _HIDE + style("H", "text", _TRUE)),
    "automatic style over a named one": _text(par(span(_M, "H")), _HIDE, style("H", "text", _TRUE)),
    "second text-properties hides": _text(par(span(_M, "H")), style("H", "text", _TRUE + _NONE)),
    "named style in this part": _text(par(span(_M, "C")), "", style("C", "text", _NONE)),
    "parent style in this part": _text(
        par(span(_M, "K")), style("K", "text", "", "C"), style("C", "text", _NONE)),
    "link inside a hidden span, named style": _text(
        par(span(link(_M, "C"), "H")), _HIDE, style("C", "text", _BOLD)),
    "footnote in a hidden paragraph": _text(par(f"a{note(par(_M))}", "HP"), _HIDE_P),
    "hidden paragraph in a footnote": _text(par(f"a{note(par(_M, 'HP'))}"), _HIDE_P),
    "text box in line in a hidden span": _text(par(span(box(par(_M)), "H")), _HIDE),
    "hidden paragraph in a text box": _text(par(f"a{box(par(_M, 'HP'))}"), _HIDE_P),
    "section": _text(section(par(_M))),
    "section over a shown span": _text(section(par(span(_M, "S"))), _SHOW),
    "section in a section": _text(section(section(par(_M), 'text:display="true"', "s2"))),
    "table in a section": _text(section(table(par(_M)))),
    "section in a table cell": _text(table(section(par(_M)) + par("a"))),
    "paragraph-anchored box in a section": _text(section(par(f"a{box(par(_M), 'paragraph')}"))),
    "hidden slide": document("presentation", slide(_TOP) + slide(par(_M), "V", 2),
                             slide_style("V", "hidden")),
    "hidden slide, first of two definitions": document(
        "presentation", slide(_TOP) + slide(par(_M), "V", 2),
        slide_style("V", "hidden") + slide_style("V", "visible")),
    "linked box in a section": _text(section(par(f"a{linked(box(par(_M), 'paragraph'))}"))),
    "box with no anchor in a section": _text(
        section(par(f"a{box(par(_M)).replace(_IN_LINE, '')}"))),
    "paragraph whose condition chose a hidden style": _text(
        _chosen("B", "HP"), _HIDE_P + style("B", "paragraph", _BOLD)),
    "attribute spelled inside another's value": _text(
        section(par(_M), "foo='a text:display=\"true\" > b' text:display=\"none\"")),
    "namespace spelled inside another attribute's value": _text(par(span(_M, "H")), _HIDE).replace(
        "<office:document", f"<office:document foo='a xmlns:text=\"{_URN}table:1.0\"'", 1),
    "chain of twenty parent styles": _text(
        par(span(_M, "c0")), "",
        "".join(style(f"c{i}", "text", "", f"c{i + 1}") for i in range(20))
        + style("c20", "text", _NONE)),
    "paragraph properties name the attribute too": _text(
        par(_M, "Q"), style("Q", "paragraph", _NONE + _TRUE.replace("text-", "paragraph-"))),
    "prefix bound to the text namespace on the element alone": _text(
        par(_bound(f'<q:span q:style-name="H">{_M}</q:span>', "q", _TEXT)), _HIDE),
    "the same, with the prefix bound to another namespace outside": _text(
        par(_bound(f'<q:span q:style-name="H">{_M}</q:span>', "q", _TEXT)), _HIDE).replace(
        "<office:document", f'<office:document xmlns:q="{_OTHER}"', 1),
    "prefix rebound on an earlier element": _text(
        par(_bound(span("a"), "xlink", _TEXT) + _bound("<text:s/>", "text", _OTHER)
            + span(_M, "H")), _HIDE),
    "text namespace of another version": _text(par(span(_M, "H")), _HIDE).replace(
        "xmlns:text:1.0", "xmlns:text:1.1"),
    "text namespace of another committee": _text(par(span(_M, "H")), _HIDE).replace(
        "opendocument:xmlns:text:1.0", "openoffice:xmlns:text:1.0"),
    "text namespace with a character reference": _text(par(span(_M, "H")), _HIDE).replace(
        "xmlns:text:1.0", "xmlns&#58;text:1.0"),
    "every namespace of another version": _text(par(span(_M, "H")), _HIDE).replace(
        ':1.0"', ':1.2"'),
    "slide, every namespace of another committee": document(
        "presentation", slide(_TOP) + slide(par(_M), "V", 2), slide_style("V", "hidden")).replace(
        "opendocument:xmlns", "openoffice:xmlns"),
    **{f"{label}, hidden": _twice(source, swap=True) for label, source in _TWICE.items()},
    # Drawn, so no claim.
    **{
        f"{label}, drawn": _twice(source) for label, source in _TWICE.items()
    },
    "style namespace of version 2.0": _text(par(span(_M, "H")), _HIDE).replace(
        "xmlns:style:1.0", "xmlns:style:2.0"),
    "style property bound to text 2.0": _text(
        par(span(_M, "H")), style("H", "text", _bound(_NONE, "text", f"{_URN}text:2.0"))),
    "span that hides over a shown parent, in a hidden paragraph": _over(_M),
    "the same, beside a drawn span in it": _over(span("a", "BY") + _M),
    "styled span in a span that hides over a shown parent, in a shown paragraph": _over(
        "a" + span(_M, "BY"), ""),
    "the same, in a paragraph a named style hides": _over("a" + span(_M, "BY"), "N"),
    "two spans, one with text of its own, in a paragraph of nothing else": _text(
        par(span("a" + span(_M, "BY"), "H")), _OVER, _OVER_NAMED),
    "two styled spans side by side in a hidden span, first": _text(
        par(span(span(_M, "BY") + span("a", "B"), "C")), _OVER, _OVER_NAMED + _NAMED_NONE),
    "two styled spans side by side in a hidden span, second": _text(
        par(span(span("a", "BY") + span(_M, "BY"), "C")), _OVER, _OVER_NAMED + _NAMED_NONE),
    "two spans on the same text, with a hidden style in the inner": _text(
        par(span(span(_M, "H"), "NY")), _OVER, _OVER_NAMED),
    "two spans on the same text, with text beside them": _text(
        par(span(span(_M, "BY"), "C") + " b"), _OVER, _OVER_NAMED + _NAMED_NONE),
    "bold span in a link whose named style hides": _text(
        par(f"a {link('b ' + span(_M, 'B'), 'C')} c"), _OVER, _NAMED_NONE),
    # Drawn, so no claim.
    "two spans that are the whole paragraph, outer hidden by a named style": _text(
        par(span(span(_M, "BY"), "C")), _OVER, _OVER_NAMED + _NAMED_NONE),
    "the same, outer hidden by its own style": _text(
        par(span(span(_M, "B"), "NY")), _OVER, _OVER_NAMED),
    "the same, with white space beside them": _text(
        par(" &#32; " + span(span(_M, "BY"), "C")),
        _OVER, _OVER_NAMED + _NAMED_NONE),
    "styled link in a link whose named style hides": _text(
        par(f"a {link('b ' + link(_M, 'Y'), 'C')} c"), _OVER, _OVER_NAMED + _NAMED_NONE),
    "span a named style hides in a link that shows": _text(
        par(f"a {link(span(_M, 'C'), 'X')} c"), _OVER, _OVER_NAMED + _NAMED_NONE),
    "link that hides in a span that shows": _text(
        par(f"a {span(link(_M, 'C'), 'S')} c"), _OVER + _SHOW, _NAMED_NONE),
    "styled span in a span that hides over a shown parent, in a hidden paragraph": _over(
        "a" + span(_M, "BY")),
    "the same, in a paragraph whose condition chose the hidden style": _over(
        "a" + span(_M, "BY"), 'B" text:cond-style-name="HP'),
    "the same, with a hidden span around both": _over("a" + span(_M, "BY"), around="H"),
    "the same, where the inner span hides over its parent too": _over("a" + span(_M, "NY")),
    "the same, with the named style and the formatting on two spans": _over(
        "a" + span(span(_M, "B"), "Y")),
    "the same, where both spans are the whole paragraph": _text(
        par(span(span(_M, "B"), "O"), "HP"), _OVER, _OVER_NAMED),
    "the same, in a hidden span that is the whole of a shown paragraph": _text(
        par(span(span("a" + span(_M, "BY"), "O") + " b", "H")), _OVER, _OVER_NAMED),
    "style property whose prefix is rebound": _text(
        par(span(_M, "H")), style("H", "text", _bound(_NONE, "text", _OTHER))),
    "span whose prefix is rebound": _text(par(_bound(span(_M, "H"), "text", _OTHER)), _HIDE),
    "prefix bound on an earlier element only": _text(
        par(_bound(span("a"), "z", _TEXT) + f'<text:span z:style-name="H">{_M}</text:span>'),
        _HIDE),
    "paragraph whose condition chose a shown style": _text(
        _chosen("HP", "B"), _HIDE_P + style("B", "paragraph", _BOLD)),
    "attribute on the paragraph properties": _text(
        par(_M, "Q"), style("Q", "paragraph", _NONE.replace("text-", "paragraph-"))),
    "slide visibility on a paragraph style": _text(
        par(_M, "Q"),
        style("Q", "paragraph", '<style:text-properties presentation:visibility="hidden"/>')),
    "slide whose named style hides": document(
        "presentation", slide(_TOP) + slide(par(_M), "V", 2), "", slide_style("V", "hidden")),
    "slide whose parent style hides": document(
        "presentation", slide(_TOP) + slide(par(_M), "V", 2), style("V", "drawing-page", "", "W"),
        slide_style("W", "hidden")),
    "text:display on a slide style": document(
        "presentation", slide(_TOP) + slide(par(_M), "V", 2), style("V", "drawing-page", _NONE)),
    "shown span in a hidden paragraph": _text(par(span(_M, "S"), "HP"), _HIDE_P + _SHOW),
    "shown span in a hidden span": _text(par(span(span(_M, "S"), "H")), _HIDE + _SHOW),
    "shown by a parent style": _text(
        par(span(_M, "K"), "HP"), _HIDE_P + style("K", "text", "", "C"), style("C", "text", _TRUE)),
    "link that a named style shows": _text(
        par(link(_M, "C"), "HP"), _HIDE_P, style("C", "text", _TRUE)),
    "link the document link style shows": _text(
        par(link(_M), "HP"), _HIDE_P,
        style('Internet_20_link" style:display-name="Internet link', "text", _TRUE)),
    "link that names an automatic style": _text(par(link(_M, "H")), _HIDE),
    "second of two definitions": _text(par(span(_M, "S")), _SHOW + style("S", "text", _NONE)),
    "second text-properties shows": _text(par(span(_M, "H")), style("H", "text", _NONE + _TRUE)),
    "automatic parent": _text(par(span(_M, "K")), _HIDE + style("K", "text", "", "H")),
    "paragraph style on a span": _text(par(span(_M, "HP")), _HIDE_P),
    "style name in another case": _text(par(span(_M, "h")), _HIDE),
    "display=NONE": _text(par(span(_M, "H")), style("H", "text", _NONE.replace("none", "NONE"))),
    "default paragraph style": _text(
        par(_M), "",
        f'<style:default-style style:family="paragraph">{_NONE}</style:default-style>'),
    "page-anchored box in a hidden paragraph": _text(
        par(f"a{box(par(_M), 'page')}", "HP"), _HIDE_P),
    "paragraph-anchored box in a hidden paragraph": _text(
        par(f"a{box(par(_M), 'paragraph')}", "HP"), _HIDE_P),
    "page-anchored box in a section": _text(section(par(f"a{box(par(_M), 'page')}"))),
    "hidden paragraph in a drawn shape": _text(par(f"a{shape(par(_M, 'HP'))}"), _HIDE_P),
    "hidden-text field": _text(
        par(f'a <text:hidden-text text:condition="ooow:1==1" text:string-value="{_M}" '
            f'text:is-hidden="true">{_M}</text:hidden-text>')),
    "hidden-paragraph field": _text(
        par(f'<text:hidden-paragraph text:condition="ooow:1==1" text:is-hidden="true"/>{_M}')),
    "span in a Calc cell": document(
        "spreadsheet", table(_TOP, par(span(_M, "H"))), _HIDE),
    "span on a slide": document("presentation", slide(_TOP + par(span(_M, "H"))), _HIDE),
    "paragraph on a slide": document("presentation", slide(_TOP + par(_M, "HP")), _HIDE_P),
    "visible slide": document("presentation", slide(_TOP) + slide(par(_M), "V", 2),
                              slide_style("V", "visible")),
    # Not drawn, and not claimed: see KNOWN_OPEN.
    "style no definition names": _text(par(span(_M, "nowhere"), "HP"), _HIDE_P),
    "link with no style in a hidden paragraph": _text(par(link(_M), "HP"), _HIDE_P),
    "section on a condition": _text(
        section(par(_M), 'text:display="condition" text:condition="ooow:1==1"')),
    "drawn shape anchored to a hidden paragraph": _text(
        par(f"a{shape(par(_M), 'paragraph')}", "HP"), _HIDE_P),
    "character-anchored box in a hidden paragraph": _text(
        par(f"a{box(par(_M), 'char')}", "HP"), _HIDE_P),
    "hidden span in a shown span in a hidden span": _text(
        par(span(span(span(_M, "H"), "S"), "H")), _HIDE + _SHOW),
    "hidden span in a shown span in a hidden paragraph": _text(
        par(span(span(_M, "H"), "S"), "HP"), _HIDE_P + _HIDE + _SHOW),
    "bold span in a span that hides over a shown parent, in a hidden paragraph": _over(
        "a" + span(_M, "B")),
    "comment": _text(par(f"a{comment(par(_M))}", "HP"), _HIDE_P),
    "hidden paragraph in a page header": _text("", _HIDE_P).replace(
        'style:page-layout-name="PM"/>', 'style:page-layout-name="PM"><style:header>'
        f'{par("a")}{par(_M, "HP")}</style:header></style:master-page>'),
}  # fmt: skip

# Text LibreOffice does not draw that the reader leaves alone, with the reason.
KNOWN_OPEN: dict[str, str] = {
    "style no definition names": "styles.xml may define it, and may show the text",
    "link with no style in a hidden paragraph": "its style is the document's, in styles.xml",
    "section on a condition": "the condition is evaluated by the application",
    "drawn shape anchored to a hidden paragraph": "a frame there is drawn",
    "character-anchored box in a hidden paragraph": "drawn in some positions",
    "hidden span in a shown span in a hidden span": "drawn where it repeats an outer value",
    "hidden span in a shown span in a hidden paragraph": "drawn where it repeats an outer value",
    "bold span in a span that hides over a shown parent, in a hidden paragraph": (
        "drawn where it takes a named style, or where both spans are the whole paragraph"
    ),
    "comment": "drawn beside the page on screen, never in a PDF export",
    "hidden paragraph in a page header": "styles.xml does not say which application draws it",
}


class _Writer:
    """One random text document or presentation; every run of text is its own marker."""

    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)  # noqa: S311 - a repeatable fuzzing seed, not a secret
        self.count = 0
        self.sections = 0

    def mark(self) -> str:
        self.count += 1
        return f"mk{self.count:03}z"

    def styles(self, family: str, names: str) -> str:
        found = []
        for name in names:
            for _ in range(self.random.choice((1, 1, 1, 2))):
                body = self.random.choice(("", _BOLD, _NONE, _NONE, _TRUE, _NONE + _TRUE))
                parent = self.random.choice(("", "", "", "X", "Y", "gone"))
                found.append(style(f"{family[0]}{name}", family, body, parent))
        return "".join(found)

    def name(self, family: str) -> str:
        return self.random.choice(("", *(f"{family[0]}{name}" for name in "ABCD"), "X", "Y"))

    def inline(self, depth: int) -> str:
        parts = [self.mark()]
        for _ in range(self.random.randrange(3) if depth else 0):
            kind = self.random.randrange(12)
            if kind < 6:
                inner = span(self.inline(depth - 1), self.name("text"))
                if self.random.randrange(8) == 0:
                    # A child still spelled ``text:`` is then in another namespace, too.
                    inner = _bound(inner, "text", self.random.choice((_TEXT, _OTHER)))
                parts.append(inner)
            elif kind < 8:
                parts.append(link(self.inline(0), self.name("text")))
            elif kind == 8:
                parts.append(note(self.paragraph(0)))
            elif kind == 9:
                parts.append(comment(par(self.mark())))
            elif kind == 10:
                anchor = self.random.choice(("as-char", "char", "paragraph"))
                frame = box(self.paragraph(0), anchor)
                parts.append(self.random.choice((frame, frame, linked(frame))))
            else:
                parts.append(f"<text:s/>{self.mark()}<text:tab/>")
            parts.append(self.mark())
        return " ".join(parts)

    def chain(self) -> str:
        """Spans and links directly in one another, most with no text of their own.

        ``inline`` puts text on both sides of every element and no link in a link, and
        LibreOffice treats spans that cover the same text differently.
        """
        text = self.mark()
        for _ in range(self.random.randint(2, 4)):
            wrap = self.random.choice((span, span, span, link))
            text = wrap(text, self.name("text"))
            if self.random.randrange(6) == 0:
                text = span(self.mark(), self.name("text")) + text
            if self.random.randrange(6) == 0:
                text = f"{self.mark()} {text}"
            if self.random.randrange(6) == 0:
                text = f"{text} {self.mark()}"
        return text

    def paragraph(self, depth: int) -> str:
        name = self.name("paragraph")
        if name and self.random.randrange(6) == 0:
            name += f'" text:cond-style-name="{self.name("paragraph")}'
        inner = self.chain() if self.random.randrange(4) == 0 else self.inline(depth)
        return par(inner, name)

    def block(self, depth: int) -> str:
        kind = self.random.randrange(8) if depth else 0
        if kind < 5:
            return self.paragraph(3)
        if kind == 5:
            return table(self.paragraph(1), self.paragraph(1))
        self.sections += 1
        shown = self.random.choice(('text:display="none"', 'text:display="true"', ""))
        blocks = "".join(self.block(depth - 1) for _ in range(self.random.randint(1, 2)))
        return section(blocks, shown, f"s{self.sections}")

    def write(self) -> str:
        body = "".join(self.block(2) for _ in range(self.random.randint(2, 4)))
        written = document(
            "text",
            _TOP + body + par("mk999z"),
            self.styles("text", "ABCD") + self.styles("paragraph", "ABCD"),
            "".join(
                style(name, family, self.random.choice(("", _NONE, _TRUE)))
                for name in "XY"
                for family in ("text", "paragraph")
            ),
        )
        # LibreOffice reads each of these names as the one it replaces.
        return re.sub(f"{_URN}([a-z-]+):1[.]0", self.spelled, written)

    def spelled(self, name: re.Match[str]) -> str:
        committee = self.random.choice(("opendocument",) * 4 + ("openoffice", "", "zz"))
        version = self.random.choice(("1.0",) * 4 + ("1.1", "1.2", "1.x", "&#49;.0"))
        return f"urn:oasis:names:tc:{committee}:xmlns:{name.group(1)}:{version}"


def drawn(folder: Path, sources: list[str]) -> list[set[str] | None]:
    """The markers on the exported page of each source, None where nothing was exported."""
    paths = []
    for index, source in enumerate(sources):
        mime = re.search(r"opendocument\.([a-z]+)", source.split("office:mimetype", 1)[1])
        suffix = {"text": "fodt", "spreadsheet": "fods", "presentation": "fodp"}[
            mime.group(1) if mime else "text"
        ]
        path = folder / f"f{index:05}.{suffix}"
        path.write_text(source, encoding="utf-8")
        paths.append(path)
    for start in range(0, len(paths), 100):
        subprocess.run(  # noqa: S603 - fixed arguments; the inputs are fixtures built above
            [shutil.which("soffice") or "soffice",
             f"-env:UserInstallation=file://{folder}/profile", "--headless", "--convert-to", "pdf",
             "--outdir", str(folder), *map(str, paths[start : start + 100])],
            check=False, capture_output=True, timeout=900,
        )  # fmt: skip
    pages: list[set[str] | None] = []
    for path in paths:
        page = path.with_suffix(".pdf")
        if not page.is_file():
            pages.append(None)
            continue
        shown = subprocess.run(  # noqa: S603 - fixed arguments; the input is a page made above
            [shutil.which("pdftotext") or "pdftotext", str(page), "-"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        # A marker broken over two lines of a narrow box is still on the page.
        pages.append(set(_MARK.findall(re.sub(r"\s+", "", shown))))
    return pages


def claimed(source: str) -> set[str]:
    pieces = odf_hidden_texts(source.encode(), Budget(time.monotonic() + 30))
    return {mark for piece in pieces for mark in _MARK.findall(piece)}


def directed(folder: Path) -> int:
    failures = 0
    pages = drawn(folder, list(DIRECTED.values()))
    for (label, source), page in zip(DIRECTED.items(), pages, strict=True):
        if page is None or "mk000z" not in page:
            print(f"NO PAGE      {label}")
            failures += 1
            continue
        hidden, claim = _M not in page, _M in claimed(source)
        known = label in KNOWN_OPEN
        if claim and not hidden:
            outcome, bad = "FALSE CLAIM", True
        elif hidden and not claim:
            outcome, bad = ("open", False) if known else ("MISS", True)
        else:
            outcome, bad = ("claimed" if claim else "drawn"), known
        failures += bad
        print(f"{outcome:<12} {label}{'  (listed as open)' if bad and known else ''}")
    return failures


def fuzz(folder: Path, count: int, seed: int) -> int:
    sources = [_Writer(seed * 1_000_003 + index).write() for index in range(count)]
    texts = claims = false = unclaimed = lost = 0
    for index, (source, page) in enumerate(zip(sources, drawn(folder, sources), strict=True)):
        if page is None or not {"mk000z", "mk999z"} <= page:
            lost += 1
            continue
        marks, claim = set(_MARK.findall(source)), claimed(source)
        texts += len(marks)
        claims += len(claim)
        unclaimed += len(marks - page - claim)
        for mark in sorted(claim & page):
            false += 1
            if false <= 10:
                print(f"FALSE CLAIM  document {index} (seed {seed}): {mark}\n{source}\n")
    print(
        f"fuzz: {count} documents, {lost} not exported whole, {texts} texts, {claims} claimed, "
        f"{false} false claims, {unclaimed} not drawn and not claimed"
    )
    return false + (lost == count)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--fuzz", type=int, default=0, help="random documents to compare")
    parser.add_argument("--seed", type=int, default=1)
    arguments = parser.parse_args()
    missing = [tool for tool in ("soffice", "pdftotext") if shutil.which(tool) is None]
    if missing:
        print(f"not run: {', '.join(missing)} not on PATH", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        if arguments.fuzz:
            failures = fuzz(folder, arguments.fuzz, arguments.seed)
        else:
            failures = directed(folder)
    print("FAIL" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
