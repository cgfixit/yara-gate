"""Folding looks at the deadline while it works, and reads the same with or without a budget."""

import random
import time

import pytest

from yara_gate import content
from yara_gate.content import Budget, ContentLimit, folded_text


def test_folding_stops_at_an_expired_deadline() -> None:
    text = "Привет как дела " * (content._FOLD_CHECK_EVERY + 1)
    with pytest.raises(ContentLimit, match="timeout"):
        folded_text(text, Budget(time.monotonic() - 1))


def test_folding_a_long_text_stops_in_its_translate_pieces(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(content, "_FOLD_CHECK_EVERY", 10**9)
    text = "­" * (content._TRANSLATE_PIECE + 1)
    with pytest.raises(ContentLimit, match="timeout"):
        folded_text(text, Budget(time.monotonic() - 1))


def test_folding_with_a_budget_reads_as_folding_without(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(content, "_FOLD_CHECK_EVERY", 3)
    monkeypatch.setattr(content, "_TRANSLATE_PIECE", 7)
    alphabet = (
        "aIgnore 1gn0r3 i g n o r e "
        "\u0418\u0433\u043d\u043e\u0440\u00ad\u200b\uff29\u1d00\x1b]0;x\x07"
    )
    rng = random.Random(7)  # noqa: S311 - fixed seed for a differential check
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(80)))
        assert folded_text(text, Budget(time.monotonic() + 60)) == folded_text(text)
