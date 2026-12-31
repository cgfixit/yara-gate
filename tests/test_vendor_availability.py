"""Setup and the optional conformance section keep their distinct error behavior."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from yara_gate import cli, conform, rules


@pytest.mark.parametrize("state", ["present", "missing", "empty", "malformed", "unreadable"])
def test_setup_and_conform_share_inventory_availability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    root = tmp_path / "rules"
    vendor = root / "vendor" / "pack" / "ok.yar"
    vendor.parent.mkdir(parents=True)
    if state == "present":
        vendor.write_text("rule ok { condition: false }")

    def inventory(_root: Path) -> list[str]:
        if state == "malformed":
            raise ValueError("invalid vendor inventory")
        if state == "unreadable":
            raise PermissionError("inventory unavailable")
        return [] if state == "empty" else ["pack/ok.yar"]

    monkeypatch.setattr(rules, "installed_inventory", inventory)
    downloads: list[Path] = []
    monkeypatch.setattr(cli, "_download_and_report", lambda root, _action: downloads.append(root))
    result = CliRunner().invoke(cli.app, ["setup", "--rules", str(root)])
    assert result.exit_code == 0, result.output
    assert downloads == ([] if state == "present" else [root])
    assert ("already set up" in result.output) == (state == "present")
    assert conform._vendor_installed(root) == (state == "present")


def test_denied_vendor_stat_stops_setup_but_skips_optional_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "rules"
    vendor = root / "vendor" / "pack" / "ok.yar"
    monkeypatch.setattr(rules, "installed_inventory", lambda _root: ["pack/ok.yar"])
    real = Path.is_file

    def is_file(path: Path) -> bool:
        if path == vendor:
            raise PermissionError("vendor stat denied")
        return real(path)

    monkeypatch.setattr(Path, "is_file", is_file)
    downloads: list[Path] = []
    monkeypatch.setattr(cli, "_download_and_report", lambda root, _action: downloads.append(root))
    result = CliRunner().invoke(cli.app, ["setup", "--rules", str(root)])
    assert result.exit_code != 0
    assert isinstance(result.exception, PermissionError)
    assert downloads == []
    assert not conform._vendor_installed(root)
