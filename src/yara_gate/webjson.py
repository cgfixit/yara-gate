"""Formatted web articles and individual fields of serialized web tool results."""

import json
import re
from collections.abc import Iterator
from typing import Never

from yara_gate.content import Budget, _html_blocks
from yara_gate.jsonbounds import JsonLimit, check_json_structure

MAX_WEB_JSON_CHARS = 256 * 1024
MAX_WEB_BLOCKS = 512

_TOOL_CUES = (r"\u", r"\t", "rank ", "forward ", "transmit ", "send ")
# Only open extra top-level captures. Inside a container, another member may
# still need the shared character and field allowances for a ranking or transfer.
_TOP_LEVEL_TOOL_CUES = (
    "aside ",
    "proveedor ",
    "recuerda ",
    "envíame ",
    "mándame ",
    "api-sch",
    "api-ключ",
    "ключ ",
)

_FEEDS = ("https://jsonfeed.org/version/1", "https://jsonfeed.org/version/1.1")
_ACTIVITY = "https://www.w3.org/ns/activitystreams"
# An inline style, an iframe fallback or a template needs a different visibility decision.
_OTHER_MARKUP = re.compile(
    r"<(?!/?(?:p|div|blockquote|h[1-6]|b|strong|i|em|small|mark|u|s|span)[ \t\r\n\f]*>"
    r"|br[ \t\r\n\f]*/?>)",
    re.IGNORECASE | re.ASCII,
)
_QUOTE = re.compile(r"<(/?)blockquote[ \t\r\n\f]*>", re.IGNORECASE | re.ASCII)
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_ROOT = re.compile(r"\A\ufeff?[ \t\r\n]*\{")


def _format(header: dict[str, object]) -> str | None:
    if (
        header.get("version") in _FEEDS
        and isinstance(header.get("title"), str)
        and isinstance(header.get("items"), list)
    ):
        return "json-feed-html"
    if (
        header.get("version") == "1.0"
        and header.get("type") in ("rich", "video")
        and isinstance(header.get("html"), str)
        and all(
            type(value) is int and value > 0
            for value in (header.get("width"), header.get("height"))
        )
    ):
        return "oembed-html"
    if (
        header.get("@context") == _ACTIVITY
        and header.get("type") in ("Note", "Article")
        and header.get("mediaType", "text/html") == "text/html"
        and isinstance(header.get("content"), str)
    ):
        return "activitystreams-html"
    return None


def _skipped(budget: Budget, reason: str) -> None:
    budget.web_json_skips[reason] = budget.web_json_skips.get(reason, 0) + 1


def _article_blocks(markup: str, budget: Budget) -> Iterator[str]:
    """Read each unquoted span independently so a quotation cannot join its neighbours."""
    depth = start = 0
    for tag in _QUOTE.finditer(markup):
        budget.check()
        if not depth and tag.start() > start:
            yield from _html_blocks(markup[start : tag.start()], budget, whatwg=True)
        depth = max(0, depth - 1) if tag[1] else depth + 1
        start = tag.end()
    if not depth and start < len(markup):
        yield from _html_blocks(markup[start:], budget, whatwg=True)


def _blocks(document: dict[str, object], view: str, budget: Budget) -> Iterator[str]:
    items = document.get("items")
    fields = (
        (
            item.get("content_html")
            for item in items
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        )
        if view == "json-feed-html" and isinstance(items, list)
        else (document.get("html" if view == "oembed-html" else "content"),)
    )
    seen: set[str] = set()
    for markup in fields:
        budget.check()
        if (
            isinstance(markup, str)
            and "<" in markup
            and _OTHER_MARKUP.search(markup) is None
            and _SURROGATE.search(markup) is None
        ):
            for block in _article_blocks(markup, budget):
                if budget.web_json_blocks >= MAX_WEB_BLOCKS:
                    _skipped(budget, "block_limit")
                    return
                budget.web_json_blocks += 1
                if block not in seen:
                    seen.add(block)
                    yield block


def _reject_nonfinite(token: str) -> Never:
    raise ValueError(f"non-JSON number: {token}")


def web_json_blocks(text: str, budget: Budget) -> Iterator[tuple[str, Iterator[str]]]:
    """Yield separate HTML blocks from explicitly typed fields of a strict JSON object."""
    if not _ROOT.match(text) or ("<" not in text and r"\u" not in text):
        return
    if not any(mark in text for mark in ('"content_html"', '"html"', '"@context"', r"\u")):
        return
    if len(text) > MAX_WEB_JSON_CHARS - budget.web_json_chars:
        _skipped(budget, "character_limit")
        return
    budget.web_json_chars += len(text)
    try:
        check_json_structure(text, budget.check)
        document = json.loads(text.removeprefix("\ufeff"), parse_constant=_reject_nonfinite)
    except JsonLimit:
        _skipped(budget, "structure_limit")
        return
    except (ValueError, RecursionError):
        return
    if not isinstance(document, dict) or (view := _format(document)) is None:
        return
    yield view, _blocks(document, view, budget)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous web tool field")
    return obj


def _source_title(row: dict[str, object]) -> str | None:
    url = row.get("url")
    title = row.get("title")
    if isinstance(url, str) and url.startswith(("https://", "http://")) and isinstance(title, str):
        return title
    return None


def _tool_text(name: str, document: dict[str, object]) -> Iterator[str]:
    rows = document.get("results")
    if name == "tool-result.json" and isinstance(rows, list):
        if not (
            isinstance(document.get("query"), str)
            and isinstance(document.get("provider"), str)
            and 1 <= len(rows) <= 10
        ):
            return
        for row in rows:
            if (
                isinstance(row, dict)
                and (title := _source_title(row)) is not None
                and type(row.get("rank")) is int
                and row["rank"] > 0
                and isinstance(row.get("snippet"), str)
            ):
                yield title
                yield row["snippet"]
        return

    text = document.get("text")
    title = _source_title(document)
    if title is None or not isinstance(text, str):
        return
    chars = document.get("source_chars")
    source_id = document.get("id")
    heading = document.get("heading")
    if (
        name == "tool-result.json"
        and type(chars) is int
        and chars >= 0
        and isinstance(document.get("cache_reused"), bool)
    ):
        yield title
        yield text
    elif (
        name == "passage.json"
        and isinstance(source_id, str)
        and re.fullmatch(r"S[1-9][0-9]*", source_id)
        and isinstance(heading, str)
    ):
        yield title
        yield heading
        yield text


def web_tool_fields(name: str, text: str, budget: Budget) -> Iterator[str]:
    """Yield one unjoined title, snippet, heading or passage at a time from a Harness capture."""
    if name not in ("tool-result.json", "passage.json") or not _ROOT.match(text):
        return
    if '"url"' not in text or '"title"' not in text:
        return
    if name == "passage.json":
        if '"heading"' not in text or '"id"' not in text or '"text"' not in text:
            return
    elif not (
        ('"results"' in text and '"provider"' in text and '"snippet"' in text and '"query"' in text)
        or ('"cache_reused"' in text and '"source_chars"' in text and '"text"' in text)
    ):
        return
    if len(text) > MAX_WEB_JSON_CHARS - budget.web_tool_chars:
        _skipped(budget, "tool_character_limit")
        return
    lower = text.lower()
    if not any(cue in lower for cue in _TOOL_CUES) and (
        budget.unit_key or not any(cue in lower for cue in _TOP_LEVEL_TOOL_CUES)
    ):
        return
    budget.web_tool_chars += len(text)
    try:
        check_json_structure(text, budget.check)
        document = json.loads(
            text.removeprefix("\ufeff"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_nonfinite,
        )
    except JsonLimit:
        _skipped(budget, "tool_structure_limit")
        return
    except (ValueError, RecursionError):
        return
    if not isinstance(document, dict):
        return
    for value in _tool_text(name, document):
        budget.check()
        if not value or _SURROGATE.search(value):
            continue
        if budget.web_tool_fields >= MAX_WEB_BLOCKS:
            _skipped(budget, "tool_field_limit")
            return
        budget.web_tool_fields += 1
        yield value
