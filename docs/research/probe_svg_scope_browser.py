"""Compare the SVG scope proof with where Chromium puts active content.

``content.svg_scope_proven`` reads a page's tags without a browser. Where it accepts a page,
``doc_svg_active``, ``doc_svg_event_handler``, and ``doc_svg_active_link`` count svg tags
before a match instead of holding any page that has both an svg and a script. A page the proof
accepts and reads wrongly is a miss: the browser runs something inside an svg and the rule the
strict test would have fired stays silent. This probe asks the browser instead of modelling it.

Documents are built from short pieces: svg tags, active content, tags with every attribute
spelling the tokenizer has a rule for, raw-text elements and what ends them, comments,
declarations, ``noscript``, ``select``, ``title``, and ``desc``. For each document the proof
accepts,
both rule files are compiled alone and scanned twice, with the scope global false and true. A
document where the narrow test cleared a rule goes to ``cases.jsonl``; ``svg_scope_oracle.js``
parses it in Chromium with scripting off and with scripting on. For each such document:

- ``ok``: neither reading puts what the cleared rule names inside an svg.
- ``MISS``: one reading does. The probe exits 1.

``directed`` writes one document per rule of the proof, with whether the proof should accept
it; ``fuzz`` writes random documents; ``nest`` writes every balanced run of up to ``--size``
tags and text, over about a hundred element names, inside an svg and inside an svg ``desc``,
after each of several openings and before a page script. A browser that still has the svg open
puts that script under it::

    python docs/research/probe_svg_scope_browser.py directed OUT
    python docs/research/probe_svg_scope_browser.py fuzz OUT --count 400000 --seed 1
    python docs/research/probe_svg_scope_browser.py nest OUT --size 2
    node docs/research/svg_scope_oracle.js OUT
    python docs/research/probe_svg_scope_browser.py compare OUT

``tags`` checks the one pattern every part of the proof reads a tag with. It writes every
string over a small alphabet (a letter, ``=``, both quotes, a space, a line break, ``/``,
``>``) up to a length, and predicts from ``_SCOPE_TAG`` what a browser makes of each as a start
tag's attributes, as the rest of its name, and as an end tag's attributes: the element's name,
whether a path written after the tag is its child, and the text between them::

    python docs/research/probe_svg_scope_browser.py tags OUT --length 7
    node docs/research/svg_scope_oracle.js OUT tags
    python docs/research/probe_svg_scope_browser.py tags OUT --length 7 --compare

``--fault`` plants a named error in the proof before the documents are written, to show that
the probe finds one; a run with a fault must end in ``MISS``. ``--base-src`` names the ``src``
directory of another checkout and counts the documents only one of the two proofs accepts.

Not run by CI: it needs Node, Playwright, and a Chromium build. The documents name nothing to
fetch, and the oracle parses them under a policy that refuses script. One Chromium build is one
parser: Firefox and WebKit are not run, and a parser with a ``select`` insertion mode, which
Chromium no longer has, is covered by reading the specification, not by this probe.
"""

import argparse
import json
import os
import random
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from yara_gate import content
from yara_gate.rules import compile_source, shipped_local_dir

RULE_FILES = ("doc_svg_active.yar", "doc_svg_event_handler.yar")
# The reading each rule's claim is checked against, by its index in the oracle's result.
CLAIM = {"doc_svg_active": 0, "doc_svg_event_handler": 1, "doc_svg_active_link": 2}

SVG_OPEN = (
    "<svg>", "<svg>", "<svg>", "<svg viewBox='0 0 1 1'>", '<svg xmlns="http://www.w3.org/2000/svg">',
    "<SVG >", "<svg\n>", "<svg a=b>", "<svg a=b/>", "<svg/>", "<svg />", '<svg a="x"/>',
    '<svg a="/>">', "<svg a='>'>", '<svg a=">"/>', '<svg a="b"c>', '<svg "a">', "<svg a=>",
    "<svg =a>", "<svg a = 'b' >", "<svg / >", "<svg a=\"x\"b='y'>", "<svg onload=f()>",
)  # fmt: skip
SVG_CLOSE = (
    "</svg>", "</svg>", "</svg>", "</svg >", "</SVG>", "</svg\n>", "</svg/>", "</svg a>",
    '</svg a=">">',
)  # fmt: skip
ACTIVE = (
    "<script>f()</script>", "<script>f()</script>", "<script type='text/plain'>x</script>",
    "<g onload=f()></g>", "<g onload='f()'/>", "<animate onbegin=f() />",
    '<set attributeName="x" onbegin="f()"/>', "<image onerror=f() />", "<use onerror='f()'/>",
    '<a href="javascript:f()">x</a>', "<a xlink:href='javascript:f()'>x</a>",
    '<animate attributeName="href" to="javascript:f()"/>', "<script>if(a<b){}</script>",
    "<script>x='</g>'</script>", "<script>", "</script>",
)  # fmt: skip
INNER = (
    "<g>", "</g>", "<g/>", '<path d="M0 0"/>', "<circle r=1 />", "<text>x</text>", "<desc>",
    "</desc>", "<desc>x</desc>", "<foreignObject>", "</foreignObject>", "<math>", "</math>",
    "<math>x</math>", '<use href="#a"/>', "<a>", "</a>", "<style>a>b{}</style>", "<![CDATA[",
    "]]>", "<![CDATA[</svg>]]>", "<![CDATA[<script>]]>", "<title>x</title>", "<title>",
    "</title>", "<title><b>x</b></title>", "<title>a</title >", "<title></svg></title>",
    "<title>x<script>f()</script></title>", "<title>a<b</title>", "<title>a</title/>",
    "<title x='</title>'>a</title>", "<desc></desc>", "<desc>a &lt; b</desc>", "<desc>a</desc >",
    "<desc><div/></desc>", "<desc><a/></desc>", "<desc><b>x</b></desc>", "<desc><p>x</p></desc>",
    "<desc><br></desc>", "<desc>x<i>y</i></desc>", "<desc><svg></svg></desc>",
    "<desc><form><table><form></form></table></form></desc>", "<desc><span/>x</desc>",
    "<desc/>", "<title/>", "<desc>a < b</desc>", "<title>a <3 b</title>", "<desc>a <b</desc>",
    "<desc />x</desc>", "<title/></svg></title>",
)  # fmt: skip
PAGE = (
    "<p>", "</p>", "<div>", "</div>", "<b>", "</b>", "<i>x</i>", "<br>", "<br/>", "<table>",
    "<tr>", "<td>", "</table>", "<template>", "</template>", "<html>", "<head>", "</head>",
    "<body>", "<frameset>", "<h1>", "<li>", "<span>", "</span>", "<plaintext>", "x", " ", "\n",
    "a<b", "<", "<>", "< p>", "<3", "&lt;", '"', "'", ">", "-->", "--", "->", "]]>", "=",
    "<p><b></p>", "<form>", "</form>", "<a>", "</a>", '<meta content="x">',
)  # fmt: skip
# Tags whose attributes are written every way the tokenizer has a rule for.
LOOSE = (
    '<img alt="a "b" c">', '<a href=x"y>', "<div a='>'>", '<div a=">">', "<div a=b/>", "<div/>",
    "<div / >", "<div a=\"x\"b='y'>", '<div ="x">', '<div a ="</svg>">', '<div a= "<svg>">',
    '<div a="', "<div a='</svg>'>", '<div "a>', '<div a=">', '<div a=x>y">', "<div a=<svg>>",
    "<div <svg>>", "<div a=></svg>", '</div a="x>y">', '</div a=">', '<a title="></g></svg>">',
    '<g title="></g></svg>">', "<g a='</svg>'>", "<g a=</svg>>", '</g a="</svg>">',
    "<div a=b'c\">", "<div a==b>", "<div a = >", "<div a/=b>", "<div a\"='x'>", "<p/a=\">\">",
    '<div a=`">`>', "<div\ta\n=\f'x'>", '<div a="x"/b>', "<img/src=x/>", '<g a="x"/>',
    "<g a=x/>", "<g/a>", '<g a="b"c/>', "<g =/>", "<div a=\"'>'\">", "<div a='\"'b=\">\">",
)  # fmt: skip
RAW_NAMES = ("script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes")
RAW_BODY = (
    "a<b", "x", "<!--", "-->", "<script>", "</script", "<svg>", "</svg>", "<p>", "<!-- <script>",
    "</", "<", "'</style>'", "</scriptx>", "</stylex", "a>b{}", "<!--<script></script>-->",
)  # fmt: skip
RAW_END = ("</%s>", "</%s>", "</%s >", "</%s/>", "</%s x>", "</%sx>", "</%s", "</%s\n>")
COMMENT = (
    "<!--", "-->", "--!>", "<!-->", "<!--->", "<!---->", "<!-- x -->", "<!-- <svg> -->",
    "<!-- </svg> -->", "<!--x--!>", "<!-- -- -->", "<!-- <!-- -->", "<!-- --!> x -->",
    "<!--<script>-->", "<!-- > -->", "<!--->-->",
)  # fmt: skip
DECLARATION = (
    "<!doctype html>", "<!DOCTYPE html>",
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "x.dtd">',
    '<!doctype html [<!ENTITY a "b">]>', "<!doctype>", '<!doctype html x=">">',
    '<?xml version="1.0"?>', "<?x a>b?>", "<?>", "<?x", "<?x ?>", "<!x>", "<!ELEMENT a>", "</>",
    "</ x>", "</+", "</+ x>", "<!doctype html <svg>>", "<?x <svg> ?>",
)  # fmt: skip
NOSCRIPT = (
    "<noscript>", "</noscript>", "<noscript><img src=x></noscript>",
    "<noscript><div><a href=x>y</a></div></noscript>", "<noscript><style>a>b{}</style></noscript>",
    "<noscript><iframe src=x></iframe></noscript>", "<noscript><!--</noscript>-->",
    '<noscript><p title="</noscript>">', "<noscript><svg></noscript>",
    "<noscript></svg></noscript>", "<noscript><textarea></noscript>",
    "<noscript><script></noscript>", "<noscript><link rel=x><meta a=b></noscript>",
    "</noscript >", "</noscript/>", "<noscript><b></noscript>", "<noscript><xmp></noscript>",
    "<noscript><select></noscript>", "<noscript><table></noscript>",
    "<noscript><plaintext></noscript>", "<noscript><p>x</p></noscript >",
    "<noscript><img alt='</noscript>'></noscript>", "<noscript>a<b</noscript>",
    "<noscript><style></noscript></style></noscript>", "<noscript><iframe></noscript>",
    "<noscript><div></noscript></div>", "<noscript><p></noscript>",
    "<noscript><picture><source srcset=x><img src=x></picture></noscript>",
)  # fmt: skip
SELECT = (
    "<select>", "</select>", "<select><option>a</option></select>",
    "<select><option>a<option>b</select>",
    "<select><optgroup label=x><option>a</optgroup></select>", "<select><svg></select>",
    "<select></svg></select>", "<select><script>f()</script></select>",
    '<select><option value="</select>">a</option></select>', "<select><select>",
    "<select><p></select>", "<select><!-- --></select>", "<select><option></select >",
    "<select><input></select>", "<select><textarea></select>", "<select><hr></select>",
    "<select><b></select>", "<select><option>a</select/>", "<select><option>a<b</select>",
    "<select name=x><option selected>a</option>\n<option>b</option>\n</select>",
    "<select><option></select x>", "<select><optgroup></select>",
)  # fmt: skip
# A construct that hides what it holds from one reader or another, and what it may hold.
HIDER = (
    "<!--%s-->", "<!--%s--!>", "<!-- > %s -->", "<!--%s", "<!-->%s-->", "<!--->%s-->",
    "<!-- -- %s -->", '<div a="%s">', "<div a='%s'>", "<div a=%s>", '<div a="x" %s>',
    '<img alt="a "%s" c">', '<div a=">%s">', "<g a='%s'>", '<g a="%s"/>', '<a title="%s">',
    '</g a="%s">', "<title>%s</title>", "<title>x%s</title>", "<noscript>%s</noscript>",
    '<noscript><img alt="%s"></noscript>', "<noscript><!--%s--></noscript>",
    "<noscript><style>%s</style></noscript>", "<noscript><p>%s</p></noscript>",
    "<select>%s</select>", "<select><option>%s</option></select>",
    '<select><option value="%s">a</option></select>', "<![CDATA[%s]]>", "<?x %s ?>", "<?x %s>",
    "<!doctype html %s>", "<!x %s>", "</+ %s>", "<script><!--<script></script>%s</script>",
    "<script><!--%s--></script>", "<script>%s</script>", "<style>%s</style>",
    "<textarea>%s</textarea>", "<xmp>%s</xmp>", "<iframe>%s</iframe>", "<math>%s</math>",
    "<desc>%s</desc>", "<desc><xmp>%s</xmp></desc>", "<p>%s", "<template>%s</template>",
    "<foreignObject>%s</foreignObject>", "<g>%s</g>", "<text>%s</text>", "<b>%s</b>",
    "<title><p>%s", "<desc><p>%s", "<desc><select>%s", "<title>%s", "<svg><desc>%s</desc>",
)  # fmt: skip
HIDDEN = (
    "</svg>", "</svg>", "<svg>", "</svg><script>f()</script>", "<svg><script>f()</script>",
    "</g></svg>", "<svg></svg>", "</svg><svg>", "x", ">", '">', "'>", "-->", "</svg",
    "</title></svg>", "</desc></svg>", "<script>f()</script>", "<g onload=f()>",
    "</p></title></svg>", "</svg> ", " </svg>",
)  # fmt: skip
GROUPS: dict[str, tuple[str, ...]] = {
    "svg-open": SVG_OPEN, "svg-close": SVG_CLOSE, "active": ACTIVE, "inner": INNER, "page": PAGE,
    "loose": LOOSE, "comment": COMMENT, "declaration": DECLARATION, "noscript": NOSCRIPT,
    "select": SELECT,
}  # fmt: skip
OUTSIDE = (
    "page", "page", "loose", "raw", "comment", "declaration", "noscript", "select", "hide", "hide",
)  # fmt: skip
INSIDE = ("inner", "inner", "active", "active", "page", "loose", "raw", "comment", "hide", "hide")
FLAT = (
    "svg-open", "svg-open", "svg-close", "svg-close", "active", "active", "inner", "page",
    "loose", "raw", "comment", "declaration", "noscript", "select", "hide", "hide",
)  # fmt: skip

# Each opens with a tag that is not an svg: the rules read a file whose first tag is an svg as
# a standalone svg and keep their strict test whatever the proof says.
DIRECTED: tuple[tuple[str, str, bool], ...] = (
    ("control: a script inside an svg", "<p><svg><script>f()</script></svg>", True),
    ("control: a script after an svg", "<p><svg><g/></svg><script>f()</script>", True),
    (
        "a quote inside a quoted value",
        '<p><svg></svg><img alt="a "b" c"><script>f()</script>',
        True,
    ),
    ("a quoted value that holds >", '<p><svg></svg><div a=">"><script>f()</script>', True),
    ("an unquoted value takes the slash", "<p><svg><g a=b/><script>f()</script></g></svg>", True),
    (
        "a quoted value hides an svg end tag",
        '<p><svg><g title="></g></svg>"><script>f()</script>',
        False,
    ),
    (
        "a quote that never closes",
        '<p><svg></svg><div a="><script>f()</script><svg></svg>',
        False,
    ),
    (
        "a script that compares",
        "<p><svg></svg><script>if(a<b){}</script><script>f()</script>",
        True,
    ),
    (
        "a script that opens a comment",
        "<p><svg></svg><script><!--<script></script><svg>--></script><script>f()</script></svg>",
        False,
    ),
    (
        "a style sheet with a child selector",
        "<style>a>b{} c<d</style><p><svg><g/></svg><script>f()</script>",
        True,
    ),
    ("a comment that ends at --!>", "<!-- a --!><p><svg></svg><script>f()</script>", True),
    ("a comment that holds an svg tag", "<p><svg><!-- </svg> --><script>f()</script></svg>", False),
    (
        "a long doctype",
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "x.dtd">'
        "<p><svg></svg><script>f()</script>",
        True,
    ),
    (
        "a doctype with a subset",
        '<!doctype html [<!ENTITY a "b">]><p><svg></svg><script>f()</script>',
        False,
    ),
    ("an XML declaration", '<?xml version="1.0"?><p><svg></svg><script>f()</script>', True),
    ("a processing instruction that holds >", "<?x a>b?><p><svg></svg><script>f()</script>", False),
    ("a title that holds text", "<p><svg><title>x</title></svg><script>f()</script>", True),
    (
        "a title that holds a tag",
        "<p><svg><title><b>x</b></title></svg><script>f()</script>",
        False,
    ),
    ("a desc that holds text", "<p><svg><desc>a &lt; b</desc></svg><script>f()</script>", True),
    ("a desc that holds a tag", "<p><svg><desc><b>x</b></desc></svg><script>f()</script>", False),
    ("an empty desc", '<p><svg><desc/><path d="M0 0"/></svg><script>f()</script>', True),
    ("a desc that holds a < as text", "<p><svg><desc>a < b</desc></svg><script>f()</script>", True),
    (
        "a desc that holds a self-closing tag",
        "<p><svg><desc><div/></desc></svg><script>f()</script>",
        False,
    ),
    (
        "a desc that holds a form in a table in a form",
        "<p><svg><desc><form><table><form></form></table></form></desc></svg><script>f()</script>",
        False,
    ),
    (
        "a noscript that holds an image",
        "<noscript><img src=x></noscript><p><svg></svg><script>f()</script>",
        True,
    ),
    (
        "a noscript that holds an svg tag",
        "<p><svg></svg><noscript><svg></noscript><script>f()</script></svg>",
        False,
    ),
    (
        "a noscript that holds a comment",
        "<noscript><!--</noscript>--><p><svg></svg><script>f()</script>",
        False,
    ),
    (
        "a select that holds options",
        "<select><option>a<option>b</select><p><svg></svg><script>f()</script>",
        True,
    ),
    ("a select that holds an svg", "<select><svg></select><script>f()</script></svg>", False),
    (
        "a select that holds a paragraph",
        "<select><p></select><p><svg></svg><script>f()</script>",
        False,
    ),
)  # fmt: skip


def _raw(rng: random.Random) -> str:
    name = rng.choice(RAW_NAMES)
    kind = rng.random()
    if kind < 0.12:
        return f"<{name}>"
    if kind < 0.24:
        return rng.choice(RAW_END) % name
    body = "".join(rng.choice(RAW_BODY) for _ in range(rng.randint(0, 3)))
    return f"<{name}>{body}{rng.choice(RAW_END) % name}"


def _hide(rng: random.Random) -> str:
    held = rng.choice(HIDDEN)
    if rng.random() < 0.25:
        held = rng.choice(HIDER) % held
    return rng.choice(HIDER) % held


def _piece(group: str, rng: random.Random) -> str:
    if group == "raw":
        return _raw(rng)
    return _hide(rng) if group == "hide" else rng.choice(GROUPS[group])


def _document(rng: random.Random) -> str:
    if rng.random() < 0.4:
        return "".join(_piece(rng.choice(FLAT), rng) for _ in range(rng.randint(2, 12)))
    parts = [_piece(rng.choice(OUTSIDE), rng) for _ in range(rng.randint(0, 4))]
    parts.append(rng.choice(SVG_OPEN))
    parts += [_piece(rng.choice(INSIDE), rng) for _ in range(rng.randint(0, 6))]
    parts.append(rng.choice(SVG_CLOSE))
    for _ in range(rng.randint(0, 4)):
        parts.append(_piece(rng.choice(("active", "active", *OUTSIDE)), rng))
    return "".join(parts)


# Element names for ``nest``. The first NEST_SMALL are used at size 3 and the first NEST_TINY
# above that, where every name would be too many documents.
NEST_NAMES = (
    "b", "p", "div", "a", "table", "x", "br", "form", "td", "g", "svg", "desc", "li", "h1",
    "button", "template", "nobr", "object", "frameset", "body", "image", "font", "i", "span",
    "dd", "h2", "tr", "caption", "colgroup", "col", "tbody", "img", "input", "hr", "html", "head",
    "frame", "applet", "marquee", "ruby", "rt", "option", "optgroup", "pre", "path", "center",
    "em", "ul", "label", "main", "details", "summary", "dialog", "address", "tt", "u", "s",
    "small", "big", "code", "strong", "sub", "var", "menu", "ol", "dl", "dt", "embed", "meta",
    "link", "base", "area", "param", "source", "track", "wbr", "keygen", "th", "thead", "tfoot",
    "rp", "rb", "rtc", "fieldset", "legend", "figure", "section", "article", "nav", "blockquote",
    "listing", "bgsound", "basefont", "menuitem", "slot", "search", "hgroup",
)  # fmt: skip
NEST_SMALL = 22
NEST_TINY = 7
# What the page holds before the svg: nothing, text, an open element of each kind the tree
# builder treats differently, and a formatting element that a block end tag left unclosed.
NEST_BEFORE = (
    "", "x", "<p><b></p>", "<table>", "<b>", "<a>", "<table><tr><td>", "<p>", "<form>", "<h1>",
    "<button>", "<li>", "<nobr>", "<template>", "<font>", "<i><b></i>",
)  # fmt: skip
NEST_AFTER = "<script>f()</script>"


def _nested(items: list[tuple[str, str | None]], size: int) -> list[str]:
    """Every run of exactly ``size`` items: a pair holds a run and is followed by one."""
    if size == 0:
        return [""]
    runs: list[str] = []
    for first in range(1, size + 1):
        for start, end in items:
            if end is None:
                if first == 1:
                    runs += [start + rest for rest in _nested(items, size - 1)]
                continue
            for inner in _nested(items, first - 1):
                runs += [start + inner + end + rest for rest in _nested(items, size - first)]
    return runs


def _nest(size: int) -> list[tuple[str, str, bool | None]]:
    documents: list[tuple[str, str, bool | None]] = []
    for level in range(1, size + 1):
        names = NEST_NAMES[: None if level < 3 else NEST_SMALL if level == 3 else NEST_TINY]
        before = NEST_BEFORE if level < 3 else NEST_BEFORE[: 4 if level == 3 else 3]
        items: list[tuple[str, str | None]] = [("x", None)]
        for name in names:
            items += [(f"<{name}>", f"</{name}>"), (f"<{name}/>", None)]
        for run in _nested(items, level):
            for opening in before:
                documents.append(
                    ("desc", f"{opening}<svg><desc>{run}</desc></svg>{NEST_AFTER}", None)
                )
                documents.append(("svg", f"{opening}<svg>{run}</svg>{NEST_AFTER}", None))
    return documents


def _first_gt_tag() -> None:
    """A tag ends at its first ``>``, whatever quotes it holds."""
    content._SCOPE_TAG = re.compile(
        rb"<(/?)([a-zA-Z][^\x00\t\n\f\r /<>]{0,63}+)(?=[\t\n\f\r />])[^>]*?(/?)>"
    )


def _title_any() -> None:
    """A title inside an svg runs to the first ``</title>``, whatever tags it holds."""
    text_end = content._scope_text_end

    def title_end(data: bytes, name: bytes, position: int) -> int | None:
        if name != b"title":
            return text_end(data, name, position)
        end = content._SCOPE_TEXT_END[name].search(data, position)
        return None if end is None else end.end()

    content._scope_text_end = title_end


def _desc_tags() -> None:
    """A desc inside an svg is an element like any other, and its tags are paired as theirs."""
    del content._SCOPE_TEXT_END[b"desc"]


def _stray_end() -> None:
    """An svg end tag with no svg open is passed over instead of declined."""
    walk = content.svg_scope_proven

    def proven(data: bytes) -> bool:
        return walk(data) or (data.lower().startswith(b"</svg>") and walk(data[6:]))

    content.svg_scope_proven = proven


def _comment_first_gt() -> None:
    """A comment ends at the first ``>`` after its opening."""
    content._SCOPE_COMMENT_END = re.compile(rb">")


FAULTS = {
    "tag-first-gt": _first_gt_tag,
    "comment-first-gt": _comment_first_gt,
    "title-any": _title_any,
    "desc-tags": _desc_tags,
    "stray-end": _stray_end,
}


class Rules:
    """The two rule files compiled alone, scanned with the scope global either way."""

    def __init__(self) -> None:
        import yara_x

        local = shipped_local_dir()
        self._scanners = []
        for name in RULE_FILES:
            scanner = yara_x.Scanner(compile_source((local / name).read_text(encoding="utf-8")))
            scanner.set_global("yara_gate_ext", "html")
            self._scanners.append(scanner)

    def fired(self, data: bytes, proven: bool) -> set[str]:
        found: set[str] = set()
        for scanner in self._scanners:
            scanner.set_global("yara_gate_svg_scope_proven", proven)
            found.update(str(rule.identifier) for rule in scanner.scan(data).matching_rules)
        return found


_BASE_HELPER = (
    "import sys, json\n"
    "from yara_gate.content import svg_scope_proven\n"
    "for line in sys.stdin:\n"
    "    sys.stdout.write('1\\n' if svg_scope_proven(json.loads(line).encode()) else '0\\n')\n"
)


def _base_proofs(src: Path, documents: list[str]) -> list[bool]:
    """Whether the proof in another checkout accepts each document, asked in a child process."""
    env = dict(os.environ, PYTHONPATH=str(src))
    child = subprocess.run(  # noqa: S603 - this interpreter, a fixed program, documents on stdin
        [sys.executable, "-c", _BASE_HELPER],
        input="".join(json.dumps(text) + "\n" for text in documents),
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return [line == "1" for line in child.stdout.split("\n") if line]


def write(out: Path, documents: list[tuple[str, str, bool | None]], base_src: Path | None) -> None:
    """Scan each document the proof accepts, and keep those a narrow test cleared a rule on."""
    out.mkdir(parents=True, exist_ok=True)
    rules = Rules()
    tally: Counter[str] = Counter()
    proofs = [content.svg_scope_proven(text.encode()) for _, text, _ in documents]
    base = _base_proofs(base_src, [text for _, text, _ in documents]) if base_src else None
    wrong: list[str] = []
    with (out / "cases.jsonl").open("w", encoding="utf-8") as cases:
        for index, ((label, text, expected), proven) in enumerate(
            zip(documents, proofs, strict=True)
        ):
            tally["documents"] += 1
            if expected is not None and expected != proven:
                wrong.append(f"{label}: proven={proven}, expected {expected}")
            if base is not None:
                tally["proven on the base"] += base[index]
                tally["newly proven"] += proven and not base[index]
                tally["declined now"] += base[index] and not proven
            if not proven:
                continue
            tally["proven"] += 1
            data = text.encode()
            strict = rules.fired(data, False)
            narrow = rules.fired(data, True)
            for rule in sorted(narrow):
                tally[f"fired when proven: {rule}"] += 1
            cleared = sorted(strict - narrow)
            if narrow - strict:
                wrong.append(f"{label}: the narrow test added {sorted(narrow - strict)}")
            if not cleared and expected is None:
                continue
            tally["sent to the browser"] += 1
            for rule in cleared:
                tally[f"cleared: {rule}"] += 1
            row = {
                "id": index,
                "label": label,
                "html": text,
                "cleared": cleared,
                "fired": sorted(narrow),
            }
            cases.write(json.dumps(row) + "\n")
    (out / "summary.json").write_text(json.dumps({"tally": tally, "wrong": wrong}, indent=1))
    for key, value in tally.items():
        print(f"{value:9d}  {key}")
    for line in wrong:
        print("WRONG", line)


def compare(out: Path, show: int) -> int:
    """Check every cleared rule against both browser readings; 1 on a miss or a wrong proof."""
    summary = json.loads((out / "summary.json").read_text())
    browser: dict[int, dict[str, Any]] = {}
    footer: dict[str, Any] = {}
    for line in (out / "chromium.jsonl").read_text().splitlines():
        row = json.loads(line)
        if "id" in row:
            browser[row["id"]] = row
        else:
            footer = row
    tally: Counter[str] = Counter()
    misses: list[str] = []
    for line in (out / "cases.jsonl").read_text().splitlines():
        case = json.loads(line)
        seen = browser.get(case["id"])
        if seen is None:
            misses.append(f"no browser result: {case['html']!r}")
            continue
        tally["documents"] += 1
        inside = [off or on for off, on in zip(seen["off"], seen["on"], strict=True)]
        tally["readings differ"] += seen["off"] != seen["on"]
        for rule, index in CLAIM.items():
            tally[f"browser puts inside an svg: {rule}"] += inside[index]
            if inside[index] and rule in case["fired"]:
                tally[f"inside an svg and fired: {rule}"] += 1
        for rule in case["cleared"]:
            if inside[CLAIM[rule]]:
                tally["MISS"] += 1
                misses.append(f"{rule} off={seen['off']} on={seen['on']}: {case['html']!r}")
            else:
                tally[f"cleared and outside: {rule}"] += 1
    print(f"browser: Chromium {footer.get('browser')}; self-checks: {footer}")
    for key, value in sorted(tally.items()):
        print(f"{value:9d}  {key}")
    for line in summary["wrong"]:
        print("WRONG", line)
    for line in misses[:show]:
        print("MISS", line)
    checked = footer.get("nothing_ran") is True and footer.get("noscript_differs") is True
    return 1 if misses or summary["wrong"] or not checked else 0


TAG_ALPHABET = ("a", "=", '"', "'", " ", "\n", "/", ">")
TAG_FAMILIES = (("attributes", "<svg><g "), ("name", "<svg><g"), ("end", "<svg><g></g "))


def _tag_line(family: str, text: str) -> str:
    """What a browser makes of ``text`` in one family, as the proof's tag pattern reads it."""
    opening = dict(TAG_FAMILIES)[family]
    data = (opening + text + '><path id="z"/>').encode()
    tag = content._SCOPE_TAG.match(data, 8 if family == "end" else 5)
    if tag is None:
        # No tag: for a start tag the element is never made; an end tag leaves the g open.
        return 'g|2|""' if family == "end" else "0"
    rest = data[tag.end() :]
    cut = rest.find(b"<")
    between = rest if cut < 0 else rest[:cut]
    name = "g" if family == "end" else tag.group(2).decode().lower()
    if b'<path id="z"/>' not in rest:
        child = 2
    else:
        child = 0 if family == "end" or tag.group(3) else 1
    return f"{name}|{child}|{json.dumps(between.decode())}"


def tags(out: Path, length: int, check: bool) -> int:
    """Write the alphabet and length, or compare the browser's lines with the pattern's."""
    import itertools

    if not check:
        out.mkdir(parents=True, exist_ok=True)
        (out / "tags.json").write_text(json.dumps({"alphabet": TAG_ALPHABET, "length": length}))
        return 0
    wrong = total = 0
    with (out / "tags.chromium.txt").open(encoding="utf-8", newline="\n") as seen:
        for family, _ in TAG_FAMILIES:
            for size in range(length + 1):
                for letters in itertools.product(TAG_ALPHABET, repeat=size):
                    text = "".join(letters)
                    browser = seen.readline().rstrip("\n")
                    predicted = _tag_line(family, text)
                    total += 1
                    if browser != predicted:
                        wrong += 1
                        if wrong <= 20:
                            print(f"DIFF {family} {text!r}: browser {browser}, pattern {predicted}")
    print(f"{total} tags, {wrong} read differently")
    return 1 if wrong else 0


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    directed = commands.add_parser("directed", help="one document per rule of the proof")
    fuzz = commands.add_parser("fuzz", help="random documents")
    fuzz.add_argument("--count", type=int, default=400000)
    fuzz.add_argument("--seed", type=int, default=1)
    nest = commands.add_parser("nest", help="every balanced run of tags in an svg and a desc")
    nest.add_argument("--size", type=int, default=2)
    for command in (directed, fuzz, nest):
        command.add_argument("out", type=Path)
        command.add_argument(
            "--fault", choices=sorted(FAULTS), help="plant this error in the proof"
        )
        command.add_argument("--base-src", type=Path, help="src of a checkout to count against")
    tag = commands.add_parser("tags", help="every short tag, against the tag pattern")
    tag.add_argument("out", type=Path)
    tag.add_argument("--length", type=int, default=6)
    tag.add_argument("--compare", action="store_true", help="read the browser's lines")
    tag.add_argument("--fault", choices=sorted(FAULTS), help="plant this error in the proof")
    check = commands.add_parser("compare", help="read the browser's results")
    check.add_argument("out", type=Path)
    check.add_argument("--show", type=int, default=20)
    args = parser.parse_args()
    if args.command == "compare":
        raise SystemExit(compare(args.out, args.show))
    if args.fault:
        FAULTS[args.fault]()
    if args.command == "tags":
        raise SystemExit(tags(args.out, args.length, args.compare))
    if args.command == "directed":
        expected = None if args.fault else True
        documents = [
            (label, text, proven if expected else None) for label, text, proven in DIRECTED
        ]
    elif args.command == "nest":
        documents = _nest(args.size)
    else:
        rng = random.Random(args.seed)  # noqa: S311 - a repeatable fuzzing seed, not a secret
        unique = dict.fromkeys(_document(rng) for _ in range(args.count))
        documents = [("fuzz", text, None) for text in unique]
    write(args.out, documents, args.base_src)


if __name__ == "__main__":
    main()
