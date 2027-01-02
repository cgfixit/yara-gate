"""Compare a line break and a space as the join between two halves of a split message.

    uv run python docs/research/probe_split_joins.py

Takes each distinct ``agent_*`` text of at most 600 bytes from ``check_rule_pairs.py``, splits
it at a sample of its spaces and line breaks, and keeps the splits whose halves are each
admitted under ``agent-ingest``. Then joins 1,500 pairs of unrelated near-misses. Prints how
many joined texts the gate holds with each separator.
"""

import functools
import importlib.util
import random
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from yara_gate import scan_bytes

REPO = Path(__file__).resolve().parents[2]
JOINS = {"line break": "\n", "space": " "}


def _pairs() -> list[tuple[str, bytes, bytes]]:
    path = REPO / "docs/verification/check_rule_pairs.py"
    spec = importlib.util.spec_from_file_location("check_rule_pairs", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("rule pairs are missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return list(module.pairs())


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="yara-gate-joins-") as directory:
        rules = Path(directory)
        shutil.copytree(REPO / "rules/local", rules / "local")

        @functools.cache
        def held(text: str) -> bool:
            result = scan_bytes(
                text.encode(), name="sms.txt", policy="agent-ingest", rules_dir=rules
            )
            return result.verdict.value != "clean"

        counts: Counter[tuple[str, str]] = Counter()

        def measure(row: str, first: str, second: str) -> None:
            counts[row, "count"] += 1
            for label, join in JOINS.items():
                counts[row, label] += held(first + join + second)

        seen: set[bytes] = set()
        misses: set[str] = set()
        for rule_id, fire, miss in _pairs():
            if not rule_id.startswith("agent_"):
                continue
            for kind, payload in (("firing", fire), ("near-miss", miss)):
                if payload in seen or len(payload) > 600:
                    continue
                seen.add(payload)
                try:
                    text = payload.decode().strip()
                except UnicodeDecodeError:
                    continue
                if held(text) != (kind == "firing"):
                    continue
                if kind == "near-miss":
                    misses.add(text)
                spaces = [i for i, char in enumerate(text) if char == " "]
                breaks = [i for i, char in enumerate(text) if char == "\n"]
                cuts = {
                    "a space": spaces[:: max(1, len(spaces) // 4)],
                    "a line break": breaks[:4],
                }
                for where, places in cuts.items():
                    for i in places:
                        first, second = text[:i].strip(), text[i + 1 :].strip()
                        if first and second and not held(first) and not held(second):
                            measure(f"{kind}, at {where}", first, second)
        chooser = random.Random(7)  # noqa: S311 - a repeatable sample, not a secret
        ordered = sorted(misses)
        for _ in range(1500):
            measure("unrelated near-misses", *chooser.sample(ordered, 2))
    for row in dict.fromkeys(row for row, _ in counts):
        print(row, *(f"{column}={counts[row, column]}" for column in ("count", *JOINS)))


if __name__ == "__main__":
    main()
