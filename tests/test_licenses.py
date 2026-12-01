"""Tests for third-party attribution and garak version pinning (G-01)."""

from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_license_and_attribution_files_exist() -> None:
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    notice_text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    third_party_text = (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")

    assert "MIT License" in license_text
    assert "Apache License, Version 2.0" in notice_text
    assert "NVIDIA" in notice_text
    assert "garak" in notice_text
    assert "Apache License 2.0" in third_party_text
    assert "NVIDIA" in third_party_text


def test_garak_is_exact_pinned_in_pyproject() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"garak==0.17.1"' in pyproject
