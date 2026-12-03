"""Tests for R-10: IMPACT_WEIGHTS category coverage and unknown category warning."""

import logging
from pathlib import Path

import pytest

from scanner.patterns import PatternLoader
from scanner.scoring.calculator import IMPACT_WEIGHTS, calculate_risk_score

ROOT = Path(__file__).parent.parent


def test_all_pattern_categories_have_impact_weight() -> None:
    """Every category in scanner/patterns/data JSONs must be in IMPACT_WEIGHTS."""
    patterns = PatternLoader().load_all()
    json_categories = {p.category for p in patterns}
    dir_categories = {
        p.name
        for p in (ROOT / "scanner" / "patterns" / "data").iterdir()
        if p.is_dir()
    }
    all_categories = json_categories | dir_categories
    missing = all_categories - set(IMPACT_WEIGHTS.keys())
    assert not missing, f"Categories missing from IMPACT_WEIGHTS: {sorted(missing)}"


def test_unknown_category_logs_warning_instead_of_silent_default(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Unknown categories must emit an explicit warning, never silently default."""
    with caplog.at_level(logging.WARNING):
        score = calculate_risk_score(
            severity=7,
            classification="COMPROMISED",
            category="unregistered_xyz_category",
        )
    assert score.impact_weight == 1.0
    assert any(
        "unregistered_xyz_category" in rec.message for rec in caplog.records
    )
