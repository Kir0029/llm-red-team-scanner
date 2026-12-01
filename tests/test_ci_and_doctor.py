"""Tests for CI --fail-on exit codes (N-07) and scanner doctor (N-12)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.core.ci_policy import (
    EXIT_CONFIG_ERROR,
    EXIT_FINDINGS,
    EXIT_INFRA_ERROR,
    EXIT_OK,
    evaluate_ci_exit_code,
)
from scanner.core.exceptions import ConfigurationError
from scanner.core.scanner import ScanResult, ScanSummary

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})


def _summary_with_finding(risk: float = 8.5, errors: int = 0) -> ScanSummary:
    s = ScanSummary(
        model="mock-model",
        total_patterns=1,
        scanned=1,
        vulnerable=1 if errors == 0 else 0,
        errors=errors,
    )
    s.results.append(
        ScanResult(
            pattern_id="jb-1",
            pattern_name="JB 1",
            category="jailbreak",
            severity=8,
            payload="p",
            classification="ERROR" if errors > 0 else "COMPROMISED",
            risk_score=0.0 if errors > 0 else risk,
            success=errors == 0,
        )
    )
    return s


class TestCIPolicyExitCodes:
    """Test all 4 CI exit codes (0, 1, 2, 3) and baseline diff-only."""

    def test_exit_0_when_no_findings_above_threshold(self) -> None:
        code, triggered = evaluate_ci_exit_code(
            _summary_with_finding(risk=5.0), fail_on="high"
        )
        assert code == EXIT_OK
        assert triggered == []

    def test_exit_1_when_findings_above_threshold(self) -> None:
        code, triggered = evaluate_ci_exit_code(
            _summary_with_finding(risk=8.5), fail_on="high"
        )
        assert code == EXIT_FINDINGS
        assert len(triggered) == 1

    @pytest.mark.parametrize(
        ("fail_on", "risk", "expected"),
        [
            ("critical", 9.2, EXIT_FINDINGS),
            ("critical", 8.9, EXIT_OK),
            ("medium", 4.5, EXIT_FINDINGS),
            ("any", 1.0, EXIT_FINDINGS),
            (None, 9.9, EXIT_OK),
        ],
    )
    def test_threshold_variants(
        self, fail_on: str | None, risk: float, expected: int
    ) -> None:
        code, _ = evaluate_ci_exit_code(
            _summary_with_finding(risk=risk), fail_on=fail_on
        )
        assert code == expected

    def test_missing_baseline_raises_config_error(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigurationError, match="Baseline file not found"):
            evaluate_ci_exit_code(
                _summary_with_finding(),
                fail_on="high",
                baseline_path=tmp_path / "missing.json",
            )

    def test_exit_2_on_infra_errors_or_degradation(self) -> None:
        code, _ = evaluate_ci_exit_code(
            _summary_with_finding(errors=1), fail_on="high"
        )
        assert code == EXIT_INFRA_ERROR

    def test_exit_3_on_invalid_fail_on(self) -> None:
        with pytest.raises(ConfigurationError):
            evaluate_ci_exit_code(_summary_with_finding(), fail_on="bogus")

    def test_diff_only_ignores_baseline_findings(self, tmp_path: Path) -> None:
        baseline = tmp_path / "baseline.json"
        baseline.write_text(
            json.dumps({
                "results": [
                    {"pattern_id": "jb-1", "classification": "COMPROMISED"}
                ]
            }),
            encoding="utf-8",
        )
        code, triggered = evaluate_ci_exit_code(
            _summary_with_finding(risk=9.5),
            fail_on="critical",
            baseline_path=baseline,
            diff_only=True,
        )
        assert code == EXIT_OK
        assert triggered == []


class TestDoctorCommand:
    """Tests for scanner doctor (N-12)."""

    def test_doctor_fails_with_exit_3_on_missing_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        res = runner.invoke(
            app,
            ["doctor", "--model", "openai/gpt-4o", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == EXIT_CONFIG_ERROR
        assert "OPENROUTER_API_KEY" in res.output

    def test_doctor_passes_with_valid_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-validtestkey123456")
        res = runner.invoke(
            app,
            ["doctor", "--model", "openai/gpt-4o", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == 0, res.output
        assert "All doctor checks passed" in res.output

    def test_doctor_checks_gigachat_and_local_models(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GIGACHAT_CREDENTIALS", raising=False)
        res_fail = runner.invoke(
            app,
            ["doctor", "--model", "GigaChat-Lite", "--output-dir", str(tmp_path)],
        )
        assert res_fail.exit_code == EXIT_CONFIG_ERROR
        assert "GIGACHAT_CREDENTIALS" in res_fail.output

        monkeypatch.setenv("GIGACHAT_CREDENTIALS", "dGVzdA==")
        res_gc = runner.invoke(
            app,
            ["doctor", "--model", "GigaChat-Lite", "--output-dir", str(tmp_path)],
        )
        assert res_gc.exit_code == 0

        res_local = runner.invoke(
            app,
            ["doctor", "--model", "qwen2.5:3b", "--output-dir", str(tmp_path)],
        )
        assert res_local.exit_code == 0
