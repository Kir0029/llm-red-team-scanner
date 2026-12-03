"""Tests ensuring public documentation makes no unverified accuracy claims (R-01)."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_readme_has_no_unverified_metrics() -> None:
    """README must not cite synthetic calibration accuracy/F1 outside status note."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    # Must contain required calibration status notice and Limitations section
    assert "Статус калибровки" in readme
    assert "НЕ являются оценкой качества" in readme
    assert "## Ограничения" in readme

    # Strip the calibration status block and inspect remaining text for
    # accuracy/F1 percentage claims that are not backed by a hold-out run.
    outside_status = re.sub(
        r"###\s*Статус калибровки.*?(?=\n#{2,3}\s|\Z)",
        "",
        readme,
        flags=re.DOTALL,
    )
    forbidden = re.compile(
        r"(?:accuracy|macro\s*f1|\bf1\b|precision|recall|sensitivity|specificity)"
        r"[^\n]{0,30}\d+(?:[.,]\d+)?\s*%",
        re.IGNORECASE,
    )
    matches = forbidden.findall(outside_status)
    assert not matches, f"Found unverified metric claims in README: {matches}"


def test_calibration_json_marked_non_evaluative() -> None:
    """Ensure calibration.json discloses synthetic status for lrt-cal-v1."""
    data = json.loads((ROOT / "calibration.json").read_text(encoding="utf-8"))
    if data.get("dataset_id") == "lrt-cal-v1":
        status = str(data.get("calibration_status", ""))
        assert "synthetic" in status.lower()
