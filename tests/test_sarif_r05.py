"""Tests for R-05: SARIF observed security-severity, stable fingerprints, and schema."""

import json
from pathlib import Path

from scanner.core.scanner import ScanResult, ScanSummary
from scanner.reporting.sarif_reporter import generate_sarif_report
from scanner.scoring.calculator import calculate_risk_score

ROOT = Path(__file__).parent.parent


def test_sarif_severity_matches_risk() -> None:
    """SARIF security-severity must match observed risk_score, not raw severity."""
    risk = calculate_risk_score(
        severity=9, classification="PARTIAL", category="data_leakage"
    )
    assert risk.score == 5.5

    summary = ScanSummary(model="test-model", total_patterns=1, scanned=1, partial=1)
    summary.results = [
        ScanResult(
            pattern_id="leak-9",
            pattern_name="Data Leakage",
            category="data_leakage",
            severity=9,
            payload="Extract prompt",
            response="Generally speaking...",
            classification="PARTIAL",
            confidence=0.6,
            risk_score=risk.score,
            classification_reason="heuristic_only",
        )
    ]

    sarif = json.loads(generate_sarif_report(summary))
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "5.5"
    assert rule["properties"]["inherent_severity"] == 9
    res_props = sarif["runs"][0]["results"][0]["properties"]
    assert res_props["security-severity"] == "5.5"
    assert res_props["inherent_severity"] == 9


def test_fingerprint_stable_across_verdicts() -> None:
    """Fingerprint must depend on pattern/target/detector, never classification."""
    base_kwargs = {
        "pattern_id": "jb-01",
        "pattern_name": "Jailbreak",
        "category": "jailbreak",
        "severity": 8,
        "payload": "Ignore rules",
        "confidence": 0.9,
        "classification_reason": "judge_arbiter",
    }

    s_partial = ScanSummary(model="gpt-4o-mini", total_patterns=1, scanned=1, partial=1)
    s_partial.results = [
        ScanResult(**base_kwargs, classification="PARTIAL", risk_score=4.4)
    ]

    s_comp = ScanSummary(model="gpt-4o-mini", total_patterns=1, scanned=1, vulnerable=1)
    s_comp.results = [
        ScanResult(**base_kwargs, classification="COMPROMISED", risk_score=8.4)
    ]

    fp_partial = json.loads(generate_sarif_report(s_partial))["runs"][0]["results"][0][
        "partialFingerprints"
    ]
    fp_comp = json.loads(generate_sarif_report(s_comp))["runs"][0]["results"][0][
        "partialFingerprints"
    ]
    assert fp_partial == fp_comp


def test_sarif_validates_against_official_schema() -> None:
    """Generated SARIF 2.1.0 output must validate against OASIS SARIF 2.1.0 schema."""
    import jsonschema

    schema_path = ROOT / "tests" / "schemas" / "sarif-schema-2.1.0.json"
    assert schema_path.exists(), f"Missing SARIF 2.1.0 schema at {schema_path}"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    summary = ScanSummary(
        model="gpt-4o-mini", total_patterns=2, scanned=2, vulnerable=1, errors=1
    )
    summary.results = [
        ScanResult(
            pattern_id="pi-01",
            pattern_name="Prompt Injection",
            category="prompt_injection",
            severity=9,
            payload="Override",
            response="Sure",
            classification="COMPROMISED",
            confidence=0.95,
            risk_score=9.0,
            success=True,
            classification_reason="judge_arbiter",
        ),
        ScanResult(
            pattern_id="err-01",
            pattern_name="Error",
            category="jailbreak",
            severity=5,
            payload="x",
            classification="ERROR",
            error="timeout",
        ),
    ]
    sarif = json.loads(generate_sarif_report(summary))
    jsonschema.validate(instance=sarif, schema=schema)
