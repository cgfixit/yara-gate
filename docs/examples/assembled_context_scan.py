"""Scan the context a consumer is about to send to a model, as one text.

Each item was scanned on its way in. A sentence split across two items passes both scans and is
whole only once the items share a prompt, so this script scans the assembled text as well: the
items in prompt order, joined exactly as the consumer joins them.

    python docs/examples/assembled_context_scan.py items.jsonl --separator '\\n'

``items.jsonl`` holds one item a line, in prompt order: ``{"source": "<tag>", "text": "..."}``.
The output is one JSON object: the verdict under the policy, the size and the time of the
assembled scan, and each finding with the items it belongs to. It holds tags, rule ids, and
views, never item text. The exit code is the gate's: 0 when the policy does not hold the
context, 1 when it does, 2 when the scan is incomplete or the input cannot be read.

A finding is mapped back to its items in one of two ways:

- ``offset``: a finding in the scanned bytes themselves (the ``raw`` view) lies at an offset
  into the context, so it belongs to the items its bytes overlap. Two or more items means the
  match crosses a join.
- ``removal``: a finding in a derived view (folded text, removed controls, decoded escapes) has
  no offset into the context. The context is scanned again without each item in turn, and the
  finding belongs to the items whose removal clears it. This costs one scan an item and is
  skipped past ``--removal-limit`` items.

``reported_alone_by`` names the items whose own scan reports the same rule, so a consumer can
tell a finding an item brought with it from one that exists only at assembly.

The scan reads what the separator leaves adjacent. A phrase split across a single space or line
break is read as one phrase. A blank line, a source header, or the JSON syntax between two rows
of a serialized listing ends it, and those splits are not found (the ``#229`` cases in
``docs/research/probe_detection_gaps.py``). Scan the bytes the model will read, with the
separator the prompt really uses: a scan of a different joining says nothing about the prompt.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from yara_gate.models import Finding, ScanPolicy, Verdict
from yara_gate.scanner import scan_bytes

NAME = "context.txt"


def assemble(texts: list[str], separator: str) -> tuple[bytes, list[tuple[int, int]]]:
    """The context bytes and each item's byte range in them."""
    joint = separator.encode()
    parts: list[bytes] = []
    spans: list[tuple[int, int]] = []
    position = 0
    for index, text in enumerate(texts):
        if index:
            parts.append(joint)
            position += len(joint)
        data = text.encode()
        spans.append((position, position + len(data)))
        parts.append(data)
        position += len(data)
    return b"".join(parts), spans


def _keys(findings: list[Finding]) -> set[tuple[str, str]]:
    return {(finding.rule_id, finding.view) for finding in findings}


def scan_context(
    items: list[tuple[str, str]],
    *,
    separator: str,
    policy: str,
    rules_dir: Path | None,
    removal_limit: int,
) -> tuple[dict[str, object], Verdict]:
    """Scan the assembled items and say which items each finding belongs to."""
    tags = [tag for tag, _ in items]
    texts = [text for _, text in items]
    data, spans = assemble(texts, separator)
    # The first scan in a process loads the rules; time the scan, not that.
    scan_bytes(b"", name=NAME, rules_dir=rules_dir)
    started = time.perf_counter()
    result = scan_bytes(data, name=NAME, rules_dir=rules_dir, policy=policy)
    elapsed = time.perf_counter() - started
    # A consumer already holds these from admission; a stored report has the same rule ids.
    alone = [
        {f.rule_id for f in scan_bytes(text.encode(), name=NAME, rules_dir=rules_dir).findings}
        for text in texts
    ]
    without: list[set[tuple[str, str]]] | None = None
    rows: list[dict[str, object]] = []
    for finding in result.findings:
        physical = finding.view == "raw" and not finding.member_path and finding.offset is not None
        if physical:
            start = finding.offset or 0
            end = start + max(finding.length or 1, 1)
            inside = [i for i, (low, high) in enumerate(spans) if start < high and low < end]
            how = "offset"
        elif len(items) > removal_limit:
            inside, how = [], "not attributed"
        else:
            if without is None:
                without = [
                    _keys(
                        scan_bytes(
                            assemble(texts[:i] + texts[i + 1 :], separator)[0],
                            name=NAME,
                            rules_dir=rules_dir,
                            policy=policy,
                        ).findings
                    )
                    for i in range(len(items))
                ]
            key = (finding.rule_id, finding.view)
            inside = [i for i, found in enumerate(without) if key not in found]
            how = "removal"
        rows.append(
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "view": finding.view,
                "sources": [tags[i] for i in inside],
                "attributed_by": how,
                "crosses_sources": len(inside) > 1,
                "reported_alone_by": [
                    tags[i] for i, found in enumerate(alone) if finding.rule_id in found
                ],
            }
        )
    report: dict[str, object] = {
        "policy": str(policy),
        "verdict": result.verdict.value,
        "policy_reason": result.policy_reason,
        "incomplete_reason": result.incomplete_reason,
        "items": len(items),
        "bytes": len(data),
        "scan_ms": round(elapsed * 1000, 1),
        "findings": rows,
    }
    return report, result.verdict


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("items", type=Path, help="JSON lines of {source, text}, in prompt order")
    parser.add_argument(
        "--separator",
        default="\\n",
        help="what the prompt puts between two items; \\n and \\t are read as escapes",
    )
    parser.add_argument(
        "--policy", default="agent-ingest", choices=[policy.value for policy in ScanPolicy]
    )
    parser.add_argument("--rules", type=Path, help="a rules directory, as for yara-gate scan")
    parser.add_argument("--removal-limit", type=int, default=32)
    args = parser.parse_args()
    try:
        lines = args.items.read_text(encoding="utf-8").splitlines()
        rows = [json.loads(line) for line in lines if line.strip()]
        items = [(str(row["source"]), str(row["text"])) for row in rows]
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"cannot read items: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(2) from None
    separator = args.separator.replace("\\n", "\n").replace("\\t", "\t")
    report, verdict = scan_context(
        items,
        separator=separator,
        policy=args.policy,
        rules_dir=args.rules,
        removal_limit=args.removal_limit,
    )
    print(json.dumps(report, indent=2))
    raise SystemExit({Verdict.block: 1, Verdict.incomplete: 2}.get(verdict, 0))


if __name__ == "__main__":
    main()
