"""safetensors and GGUF headers: a file whose own header lies about its layout is held."""

import json
from collections.abc import Callable

import pytest

from yara_gate.models import Severity, Verdict
from yara_gate.scanner import scan_bytes

_SAFETENSORS = "heuristic_safetensors_header"
_GGUF = "heuristic_gguf_header"


def _safetensors(header: object, body: bytes = b"") -> bytes:
    raw = json.dumps(header).encode()
    return len(raw).to_bytes(8, "little") + raw + body


def _text(value: bytes) -> bytes:
    return len(value).to_bytes(8, "little") + value


def _gguf(version: int = 3, tensors: int = 0, pairs: int = 0, body: bytes = b"") -> bytes:
    counts = tensors.to_bytes(8, "little") + pairs.to_bytes(8, "little")
    return b"GGUF" + version.to_bytes(4, "little") + counts + body


_TENSOR = {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}
# One string pair, one string array of two, and one tensor of one dimension at offset 0.
_PAIR = _text(b"general.name") + (8).to_bytes(4, "little") + _text(b"tiny")
_ARRAY = (
    _text(b"tokens")
    + (9).to_bytes(4, "little")
    + (8).to_bytes(4, "little")
    + (2).to_bytes(8, "little")
    + _text(b"a")
    + _text(b"b")
)
_GGUF_TENSOR = (
    _text(b"w")
    + (1).to_bytes(4, "little")
    + (4).to_bytes(8, "little")
    + (0).to_bytes(4, "little")
    + (0).to_bytes(8, "little")
)


def _rules(data: bytes, name: str) -> set[str]:
    result = scan_bytes(data, name=name)
    assert result.incomplete_reason is None
    assert all(f.severity is Severity.block for f in result.findings)
    return {f.rule_id for f in result.findings}


def test_well_formed_model_files_are_clean() -> None:
    safetensors = _safetensors({"__metadata__": {"format": "pt"}, "w": _TENSOR}, b"\0" * 4)
    assert scan_bytes(safetensors, name="m.safetensors").verdict is Verdict.clean
    gguf = _gguf(tensors=1, pairs=2, body=_PAIR + _ARRAY + _GGUF_TENSOR)
    assert scan_bytes(gguf, name="m.gguf").verdict is Verdict.clean


@pytest.mark.parametrize(
    "data",
    [
        b"\0" * 7,
        # The header says it is a megabyte long in a ten-byte file.
        (10**6).to_bytes(8, "little") + b"{}",
        (2).to_bytes(8, "little") + b"xx",
        _safetensors(["w"]),
        _safetensors({"w": "F32"}),
        _safetensors({"w": {"dtype": "F32", "shape": [1]}}, b"\0" * 4),
        _safetensors({"w": {"data_offsets": [0, "4"]}}, b"\0" * 4),
        _safetensors({"w": {"data_offsets": [4, 0]}}, b"\0" * 4),
        _safetensors({"w": {"data_offsets": [-4, 0]}}, b"\0" * 4),
        # A tensor that ends past the data the file holds.
        _safetensors({"w": {"data_offsets": [0, 8]}}, b"\0" * 4),
    ],
    ids=[
        "short",
        "header-longer-than-file",
        "not-json",
        "not-an-object",
        "tensor-not-an-object",
        "no-offsets",
        "offset-not-a-number",
        "end-before-start",
        "negative-start",
        "end-past-data",
    ],
)
def test_a_safetensors_header_that_lies_is_held(data: bytes) -> None:
    assert _rules(data, "m.safetensors") == {_SAFETENSORS}


def test_the_safetensors_check_goes_by_the_suffix() -> None:
    lying = (10**6).to_bytes(8, "little") + b"{}"
    assert _rules(lying, "m.bin") == set()


@pytest.mark.parametrize(
    "data",
    [
        _gguf(version=9),
        # Two pairs declared, one present.
        _gguf(pairs=2, body=_PAIR),
        _gguf(tensors=1),
        # A string that says it is longer than the file.
        _gguf(pairs=1, body=_text(b"k") + (8).to_bytes(4, "little") + (99).to_bytes(8, "little")),
        # A value type GGUF does not define.
        _gguf(pairs=1, body=_text(b"k") + (13).to_bytes(4, "little") + b"\0" * 8),
        # An array that declares two strings and holds one.
        _gguf(pairs=1, body=_ARRAY[:-9]),
        # Nine dimensions, and a tensor whose data starts past the end of the file.
        _gguf(tensors=1, body=_text(b"w") + (9).to_bytes(4, "little") + b"\0" * 84),
        _gguf(tensors=1, body=_GGUF_TENSOR[:-8] + (10**6).to_bytes(8, "little")),
    ],
    ids=[
        "version",
        "missing-pair",
        "missing-tensor",
        "string-past-end",
        "unknown-type",
        "short-array",
        "dimensions",
        "tensor-offset",
    ],
)
def test_a_gguf_header_that_lies_is_held(data: bytes) -> None:
    assert _rules(data, "m.gguf") == {_GGUF}


def _byte_array(count: int) -> bytes:
    header = (9).to_bytes(4, "little") + (0).to_bytes(4, "little") + count.to_bytes(8, "little")
    return _text(b"k") + header + b"\0" * count


@pytest.mark.parametrize(
    "build",
    [
        # Each file is well formed at any count: only the limit of 100,000 decides.
        lambda count: _gguf(pairs=count, body=(_text(b"k") + b"\0" * 5) * count),
        lambda count: _gguf(tensors=count, body=(_text(b"w") + b"\0" * 16) * count),
    ],
    ids=["pairs", "tensors"],
)
def test_a_gguf_count_past_the_limit_is_held(build: Callable[[int], bytes]) -> None:
    assert _rules(build(100_000), "m.gguf") == set()
    assert _rules(build(100_001), "m.gguf") == {_GGUF}


@pytest.mark.parametrize("count", [100_000, 100_001])
def test_gguf_array_items_are_limited_by_available_bytes(count: int) -> None:
    data = _gguf(pairs=1, body=_byte_array(count))
    assert _rules(data, "m.gguf") == set()
    assert _rules(data[:-1], "m.gguf") == {_GGUF}


@pytest.mark.parametrize("element,body", [(0, b"x"), (8, _text(b"x"))], ids=["byte", "string"])
def test_gguf_array_depth_counts_containers_only(element: int, body: bytes) -> None:
    entry = _text(b"k") + (9).to_bytes(4, "little")
    nested = (9).to_bytes(4, "little") + (1).to_bytes(8, "little")
    leaf = element.to_bytes(4, "little") + (1).to_bytes(8, "little") + body
    assert _rules(_gguf(pairs=1, body=entry + nested * 63 + leaf), "m.gguf") == set()
    assert _rules(_gguf(pairs=1, body=entry + nested * 64 + leaf), "m.gguf") == {_GGUF}


def test_the_gguf_check_goes_by_the_magic_or_the_suffix() -> None:
    # The magic alone is enough: a renamed model file is still read as one.
    assert _rules(_gguf(pairs=2, body=_PAIR), "m.bin") == {_GGUF}
    # So is the suffix alone: a .gguf without the magic is not a model.
    assert _rules(b"plain text in a file named like a model", "m.gguf") == {_GGUF}
    assert _rules(_gguf(pairs=1, body=_PAIR), "m.bin") == set()
