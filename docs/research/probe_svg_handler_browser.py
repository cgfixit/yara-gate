"""Compare how ``doc_svg_event_handler`` reads a start tag with how Chromium reads it.

The rule finds a handler with two strings: a walk from the element's name over the tag's other
attributes, which stops where an attribute named for the handler begins, and the handler from
its name on, placed where the walk ends (``rules/templates/fragments.toml``). The walk is a
regular expression that follows the HTML tokenizer's attribute states, and for an element name
under a namespace prefix the attribute syntax of XML. A walk that reads a tag differently from
a parser is a miss (the browser gives the element a handler and the rule is silent) or a false
hold (the rule names a handler the element does not have). This probe asks the browser.

``write`` puts a plan in ``OUT/handler.json``: for each family, every string over a small
alphabet up to a length, written straight after the element's name; random longer strings over
a wider alphabet; and a few long tags with the outcome each is known to have. ``compare`` scans
each document with the rule file compiled alone and reads the browser's answers::

    python docs/research/probe_svg_handler_browser.py write OUT --length 6 --fuzz 400000
    node docs/research/svg_handler_oracle.js OUT
    python docs/research/probe_svg_handler_browser.py compare OUT

For each document:

- ``MISS``: the browser gives a counted element a handler with a body and the rule is silent.
- ``WRONG``: the rule fires and the browser's element has no such handler, or the element's
  name ran on and is another element.
- ``cut`` and ``malformed`` are counted and pass: the rule fires on a tag that the end of the
  document cut (an HTML parser then makes no element), or in a document an XML parser refuses
  for something outside the tag. The rule reads one tag, not the document.

The link families do the same for ``doc_svg_active_link``: the attributes of an ``a`` element
in a page, in an SVG document, and under a prefix, where the browser's answer is whether the
href it resolves for the link (``href`` before ``xlink:href``) is a ``javascript:`` URL; and
the attributes of a ``set``, where the answer is whether ``to``, ``from``, or ``values`` holds
one. Two more outcomes are counted there and pass: ``prefixed``, the rule fires on an href under
a prefix that the browser does not follow (one bound to another namespace, one inside a quoted
value, one beside an unprefixed href), and ``lenient``, the animation string reads a name
inside the value of an attribute written with white space before its ``=``.

Any ``MISS`` or ``WRONG`` exits 1, and so does a known case whose outcome moved. ``--fault``
plants a named error in the rule before it is compiled, to show that the probe finds one; a run
with a fault must exit 1.

The alphabets leave out what the walk is known not to read, and ``_known`` holds one case of
each with the outcome it has today: ``<`` inside an attribute name or an unquoted value, a
handler more than about 4,000 bytes into its tag, a handler whose whole value is a character
reference to white space, 256 bytes of white space as a handler's value, and in XML a handler
name in capitals, which only an HTML parser lowercases.

Not run by CI: it needs Node, Playwright, and a Chromium build. The documents name nothing to
fetch, and the oracle parses them under a policy that refuses script. One Chromium build is one
parser: Firefox and WebKit are not run.
"""

import argparse
import itertools
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any

from yara_gate.rules import compile_source, shipped_local_dir

RULE_FILE = "doc_svg_event_handler.yar"
RULE = "doc_svg_event_handler"
LINK_RULE = "doc_svg_active_link"
SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
# The namespaces a link family's root binds: x to XLink, y to something else.
LINK_NS = f'xmlns:x="{XLINK_NS}" xmlns:y="urn:y"'
# The URL schemes a link family's oracle answers 1 for: the one the rule counts. A data: or
# vbscript: target is not the rule's subject, so the oracle is not asked about one.
LINK_SCHEMES = ["javascript:"]
# The element under test is the only counted element in a document: the svg that holds it is
# left out of the names the oracle counts, so "no element" means the tag made none.
FAMILIES: dict[str, dict[str, Any]] = {
    "html-error": {
        "type": "text/html",
        "open": "<p>x</p><svg><image",
        "close": '><path id="z"/></svg>',
        "handler": "onerror",
        "names": ["image", "feimage", "use"],
        "ext": "html",
    },
    "html-begin": {
        "type": "text/html",
        "open": "<p>x</p><svg><set",
        "close": '><path id="z"/></svg>',
        "handler": "onbegin",
        "names": ["animate", "animatemotion", "animatetransform", "animatecolor", "set"],
        "ext": "html",
    },
    "xml-error": {
        "type": "image/svg+xml",
        "open": f'<s:svg xmlns:s="{SVG_NS}"><s:image',
        "close": "/></s:svg>",
        "handler": "onerror",
        "names": ["image", "feimage", "use"],
        "ext": "svg",
    },
    "xml-begin": {
        "type": "image/svg+xml",
        "open": f'<s:svg xmlns:s="{SVG_NS}"><s:set',
        "close": "/></s:svg>",
        "handler": "onbegin",
        "names": ["animate", "animatemotion", "animatetransform", "animatecolor", "set"],
        "ext": "svg",
    },
    # doc_svg_active_link. The oracle answers 1 when the a element's href, as the browser
    # resolves it (href before xlink:href), is a javascript: URL.
    "html-link": {
        "type": "text/html",
        "open": "<p>x</p><svg><a",
        "close": '><path id="z"/></svg>',
        "kind": "link",
        "schemes": LINK_SCHEMES,
        "handler": "href",
        "names": ["a"],
        "ext": "html",
    },
    "xml-link": {
        "type": "image/svg+xml",
        "open": f'<svg xmlns="{SVG_NS}" {LINK_NS}><a',
        "close": "/></svg>",
        "kind": "link",
        "schemes": LINK_SCHEMES,
        "handler": "href",
        "names": ["a"],
        "ext": "svg",
    },
    "xml-prefixed-link": {
        "type": "image/svg+xml",
        "open": f'<s:svg xmlns:s="{SVG_NS}" {LINK_NS}><s:a',
        "close": "/></s:svg>",
        "kind": "link",
        "schemes": LINK_SCHEMES,
        "handler": "href",
        "names": ["a"],
        "ext": "svg",
    },
    # The animation string. The oracle answers 1 when the element has a to, from, or values
    # attribute whose value holds javascript: once tab, line feed, and carriage return are
    # deleted, which is the rule's own test of a value: the tag is what the browser reads.
    "html-animate": {
        "type": "text/html",
        "open": "<p>x</p><svg><set",
        "close": '><path id="z"/></svg>',
        "kind": "animate",
        "handler": "to",
        "names": ["set", "animate"],
        "ext": "html",
    },
}
SHARED = ("type", "open", "close", "handler", "names", "kind", "schemes")
# What ends an element name for the HTML tokenizer; any other first character is more name.
NAME_END = "\t\n\x0c\r />"


def _alphabet(family: str, wide: bool) -> list[str]:
    """Tokens for one family: the handler, names that only resemble it, and the tag's syntax."""
    handler = FAMILIES[family]["handler"]
    near = handler[:-1]
    kind = FAMILIES[family].get("kind")
    if kind == "link":
        html = family.startswith("html")
        prefixed = "xlink:href" if html else "x:href"
        short = ["href", prefixed, "=", '"', " ", "javascript:f()", "#", "/", ">", "'"]
        more = [
            "HREF", "hre", "hrefs", "y:href", "x:href", "xlink:href", "=", " ", " ", '"', "a",
            "\n", "\t", "x:", "java\tscript:f()", " javascript:f()", "Javascript:f()", "title",
            "-", "1", "&lt;",
        ]  # fmt: skip
        return short + more if wide else short
    if kind == "animate":
        short = ["to", "from", "=", '"', " ", "javascript:f()", "#", "/", ">", "'"]
        more = [
            "values", "TO", "goto", "to2", "=", " ", " ", '"', "a", "\n", "\t", "x;", "x:to",
            "java\tscript:f()", "attributeName", "-", "1",
        ]  # fmt: skip
        return short + more if wide else short
    if family.startswith("html"):
        short = [handler, "=", '"', "'", " ", "/", ">", "a", near, "s", "\n"]
        more = [
            handler.upper(), handler.capitalize(), "=", " ", "x", "1", "on", "o", "\t", "\x0c",
            "\r", "data-", "x:", "f()", "`", "\\", "-", handler + "s",
        ]  # fmt: skip
    else:
        short = [handler, "=", '"', "'", " ", "a", "/", ">"]
        more = [
            "=", " ", " ", '"', "b", "x:", "\n", "\t", "f()", handler + "s", near, "&lt;",
            "&amp;", "<", "-", "1",
        ]  # fmt: skip
    return short + more if wide else short


def _known_links(blank: str) -> list[dict[str, Any]]:
    """The same for doc_svg_active_link: (family, text after the name, browser, rule)."""
    js = '"javascript:f()"'
    rows: list[tuple[str, str, str, bool]] = [
        # An href far from its value, and after a long value.
        ("html-link", f" href{blank}={js}", "1", True),
        ("html-link", f" href={blank}{js}", "1", True),
        ("html-link", f"/xlink:href{blank}={js}", "1", True),
        ("html-link", ' title="' + "A" * 3000 + f'"href={js}', "1", True),
        ("html-animate", ' id="' + "A" * 3000 + f'"to={js}', "1", True),
        # Not read: past 4,096 bytes, and a < in a name.
        ("html-link", f"{blank}href={js}", "1", False),
        ("html-link", f" a<b href={js}", "1", False),
        # The legacy no-op target is a javascript: URL the rule leaves alone.
        ("html-link", ' href="javascript:void(0)"', "1", False),
        ("html-link", ' href="javascript:"', "1", False),
        # Held though the browser follows the unprefixed href: an href under a prefix counts
        # wherever it starts in the bytes the walk read, a quoted value included.
        ("html-link", f' xlink:href={js} href="#"', "e", True),
        ("html-link", ' title="x xlink:href=javascript:f()"', "e", True),
        # Held in XML too: the strings are case-insensitive.
        ("xml-link", f" HREF={js}", "e", True),
    ]
    return [
        {"family": family, "text": text, "browser": browser, "rule": rule}
        for family, text, browser, rule in rows
    ]


def _known() -> list[dict[str, Any]]:
    """Long tags and the shapes the alphabets leave out: the browser's answer and the rule's."""
    blank = " " * 5000
    return [
        {"family": "html-error", "text": f" onerror{blank}=f()", "browser": "1", "rule": True},
        {"family": "html-error", "text": f" onerror={blank}f()", "browser": "1", "rule": True},
        {"family": "html-error", "text": f' onerror="{blank}f()"', "browser": "1", "rule": True},
        {"family": "html-begin", "text": f"/onbegin{blank}=f()", "browser": "1", "rule": True},
        {
            "family": "html-error",
            "text": ' href="data:image/png;base64,' + "A" * 3000 + '"onerror=f()',
            "browser": "1",
            "rule": True,
        },
        {
            "family": "xml-error",
            "text": ' href="' + "A" * 3000 + f'" onerror{blank}="f()"',
            "browser": "1",
            "rule": True,
        },
        # Not read. A < in a name or an unquoted value ends the walk, so that a file of start
        # tags is not walked from each one to the limit; the tokenizer takes it as a character.
        {"family": "html-error", "text": " a<b onerror=f()", "browser": "1", "rule": False},
        {"family": "html-error", "text": " a=b<c onerror=f()", "browser": "1", "rule": False},
        # Not read. YARA-X ends a match 4,096 bytes from its start.
        {"family": "html-error", "text": f"{blank}onerror=f()", "browser": "1", "rule": False},
        {
            "family": "html-error",
            "text": ' href="' + "A" * 5000 + '" onerror=f()',
            "browser": "1",
            "rule": False,
        },
        # Held without a body: past 256 bytes of white space the value's end is not read, and a
        # character reference is not decoded.
        {"family": "html-error", "text": f' onerror="{" " * 300}"', "browser": "e", "rule": True},
        {"family": "html-error", "text": ' onerror="&#32;"', "browser": "e", "rule": True},
        {"family": "xml-error", "text": ' onerror="&#32;"', "browser": "e", "rule": True},
        # Held in XML too. The strings are case-insensitive, as an HTML parser is; an XML
        # parser is not, and the rule cannot tell which will read an SVG file.
        {"family": "xml-error", "text": ' ONERROR="f()"', "browser": "e", "rule": True},
        *_known_links(blank),
    ]  # fmt: skip


def write(out: Path, length: int, xml_length: int, fuzz: int, seed: int) -> int:
    rng = random.Random(seed)  # noqa: S311 - a repeatable fuzzing seed, not a secret
    plan: list[dict[str, Any]] = []
    for name, family in FAMILIES.items():
        shared = {key: family[key] for key in SHARED if key in family}
        size = length if name.startswith("html") else xml_length
        plan.append({"family": name, "alphabet": _alphabet(name, False), "length": size, **shared})
        if fuzz:
            wide = _alphabet(name, True)
            texts = ["".join(rng.choices(wide, k=rng.randint(4, 16))) for _ in range(fuzz)]
            plan.append({"family": name, "texts": texts, **shared})
    known = _known()
    for item in known:
        family = FAMILIES[item["family"]]
        shared = {key: family[key] for key in SHARED if key in family}
        plan.append({"family": item["family"], "texts": [item["text"]], "known": item, **shared})
    out.mkdir(parents=True, exist_ok=True)
    (out / "handler.json").write_text(json.dumps({"families": plan}), encoding="utf-8")
    total = sum(
        len(part["texts"])
        if "texts" in part
        else sum(len(part["alphabet"]) ** size for size in range(part["length"] + 1))
        for part in plan
    )
    print(f"{total} documents planned in {out / 'handler.json'}")
    return 0


def _slash_fault(source: str) -> str:
    # The class that ends the element name loses its slash: <image/onerror=...> is not read.
    names = "(<image|<feImage|<svg|<use)"
    return source.replace(names + "[\\t\\n\\x0c\\r \\/]", names + "[\\t\\n\\x0c\\r ]")


def _inside_fault(source: str) -> str:
    # A handler anywhere in the bytes a walk read counts: one inside a quoted value fires.
    return source.replace(" at (@[i] + ![i])", " in (@[i]..@[i] + ![i])")


def _link_slash_fault(source: str) -> str:
    # The same for the link's element name: <a/href=...> is not read.
    return source.replace("(<a)[\\t\\n\\x0c\\r \\/]", "(<a)[\\t\\n\\x0c\\r ]")


def _link_inside_fault(source: str) -> str:
    # An unprefixed href anywhere in the bytes a walk read counts.
    return source.replace("$href at (@[i] + ![i]) and not", "$href in (@[i]..@[i] + ![i]) and not")


FAULTS = {
    "slash": _slash_fault,
    "inside": _inside_fault,
    "link-slash": _link_slash_fault,
    "link-inside": _link_inside_fault,
}


class Rule:
    """The rule file compiled alone, scanned as an SVG document or as a page it does not prove."""

    def __init__(self, fault: str | None) -> None:
        import yara_x

        source = (shipped_local_dir() / RULE_FILE).read_text(encoding="utf-8")
        if fault:
            changed = FAULTS[fault](source)
            if changed == source:
                raise SystemExit(f"fault {fault} changed nothing: the rule's text has moved")
            source = changed
        self._scanner = yara_x.Scanner(compile_source(source))
        # False keeps the strict test, so the answer is the walk's alone.
        self._scanner.set_global("yara_gate_svg_scope_proven", False)

    def fires(self, data: bytes, ext: str, rule_id: str) -> bool:
        self._scanner.set_global("yara_gate_ext", ext)
        return any(
            str(rule.identifier) == rule_id for rule in self._scanner.scan(data).matching_rules
        )


def compare(out: Path, show: int, fault: str | None) -> int:
    plan = json.loads((out / "handler.json").read_text(encoding="utf-8"))["families"]
    lines = (out / "handler.chromium.txt").read_text(encoding="utf-8").split("\n")
    answers, summary = lines[0], json.loads(lines[1])
    rule = Rule(fault)
    counts: Counter[tuple[str, str]] = Counter()
    shown = 0
    moved = 0
    position = 0
    for part in plan:
        family = FAMILIES[part["family"]]
        opening, closing = family["open"], family["close"]
        html = part["type"] == "text/html"
        if "texts" in part:
            texts: Any = part["texts"]
        else:
            texts = (
                "".join(letters)
                for size in range(part["length"] + 1)
                for letters in itertools.product(part["alphabet"], repeat=size)
            )
        for text in texts:
            browser = answers[position]
            position += 1
            kind = family.get("kind")
            rule_id = LINK_RULE if kind else RULE
            fired = rule.fires((opening + text + closing).encode(), family["ext"], rule_id)
            known = part.get("known")
            if known is not None:
                same = browser == known["browser"] and fired == known["rule"]
                counts[(part["family"], "known" if same else "KNOWN MOVED")] += 1
                if not same:
                    moved += 1
                    print(
                        f"KNOWN MOVED {part['family']} {text[:60]!r}: browser {browser} (was "
                        f"{known['browser']}), rule {fired} (was {known['rule']})"
                    )
                continue
            if browser == "1" and not fired:
                verdict = "MISS"
            elif fired and browser == "e" and kind == "link" and ":href" in text.lower():
                # An href under a prefix counts wherever it starts in the tag.
                verdict = "prefixed"
            elif fired and browser == "e" and kind == "animate":
                # The animation walk also reads `x = "v"` as three names.
                verdict = "lenient"
            elif fired and browser == "e":
                verdict = "WRONG"
            elif fired and browser == "0" and html and text[:1] not in NAME_END:
                # The name ran on, so the element is another one.
                verdict = "WRONG"
            elif fired and browser == "0":
                verdict = "cut"
            elif fired and browser == "x":
                verdict = "malformed"
            else:
                verdict = "agree"
            counts[(part["family"], verdict)] += 1
            if verdict in ("MISS", "WRONG") and shown < show:
                shown += 1
                print(f"{verdict} {part['family']} {text!r}: browser {browser}, rule {fired}")
    if position != len(answers):
        raise SystemExit(f"{len(answers)} answers for {position} documents: write and read differ")
    for name in FAMILIES:
        row = ", ".join(
            f"{count} {verdict}" for (fam, verdict), count in sorted(counts.items()) if fam == name
        )
        print(f"{name}: {row}")
    bad = sum(count for (_, verdict), count in counts.items() if verdict in ("MISS", "WRONG"))
    print(f"{position} documents, {bad} read differently, Chromium {summary['browser']}")
    return 1 if bad or moved else 0


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("write", help="write the plan the oracle reads")
    plan.add_argument("out", type=Path)
    plan.add_argument("--length", type=int, default=6, help="longest enumerated HTML tag")
    plan.add_argument("--xml-length", type=int, default=6, help="longest enumerated XML tag")
    plan.add_argument("--fuzz", type=int, default=0, help="random tags per family")
    plan.add_argument("--seed", type=int, default=1)
    check = commands.add_parser("compare", help="read the browser's answers")
    check.add_argument("out", type=Path)
    check.add_argument("--show", type=int, default=20)
    check.add_argument("--fault", choices=sorted(FAULTS), help="plant this error in the rule")
    args = parser.parse_args()
    if args.command == "write":
        raise SystemExit(write(args.out, args.length, args.xml_length, args.fuzz, args.seed))
    raise SystemExit(compare(args.out, args.show, args.fault))


if __name__ == "__main__":
    main()
