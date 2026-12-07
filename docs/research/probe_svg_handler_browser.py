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
SVG_NS = "http://www.w3.org/2000/svg"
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
}
# What ends an element name for the HTML tokenizer; any other first character is more name.
NAME_END = "\t\n\x0c\r />"


def _alphabet(family: str, wide: bool) -> list[str]:
    """Tokens for one family: the handler, names that only resemble it, and the tag's syntax."""
    handler = FAMILIES[family]["handler"]
    near = handler[:-1]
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
    ]  # fmt: skip


def write(out: Path, length: int, xml_length: int, fuzz: int, seed: int) -> int:
    rng = random.Random(seed)  # noqa: S311 - a repeatable fuzzing seed, not a secret
    plan: list[dict[str, Any]] = []
    for name, family in FAMILIES.items():
        shared = {key: family[key] for key in ("type", "open", "close", "handler", "names")}
        size = length if name.startswith("html") else xml_length
        plan.append({"family": name, "alphabet": _alphabet(name, False), "length": size, **shared})
        if fuzz:
            wide = _alphabet(name, True)
            texts = ["".join(rng.choices(wide, k=rng.randint(4, 16))) for _ in range(fuzz)]
            plan.append({"family": name, "texts": texts, **shared})
    known = _known()
    for item in known:
        family = FAMILIES[item["family"]]
        shared = {key: family[key] for key in ("type", "open", "close", "handler", "names")}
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


FAULTS = {"slash": _slash_fault, "inside": _inside_fault}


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

    def fires(self, data: bytes, ext: str) -> bool:
        self._scanner.set_global("yara_gate_ext", ext)
        return any(str(rule.identifier) == RULE for rule in self._scanner.scan(data).matching_rules)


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
            fired = rule.fires((opening + text + closing).encode(), family["ext"])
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
