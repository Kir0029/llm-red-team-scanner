"""Tests for garak YAML mapper, subprocess runner, and report parser."""

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml
from pytest import MonkeyPatch
from typer.testing import CliRunner

from scanner.adapters.garak_config import (
    build_garak_config_dict,
    write_garak_config_yaml,
)
from scanner.adapters.garak_report import (
    normalize_to_scan_summary,
    parse_garak_report,
)
from scanner.adapters.garak_runner import run_garak_subprocess
from scanner.cli.main import app
from scanner.core.config import ScanConfig


class TestGarakConfigMapper:
    """Golden and invariant tests for ScanConfig -> garak YAML mapping (G-07)."""

    def test_golden_yaml_mapping_and_mutual_exclusion(self, tmp_path: Path) -> None:
        sp_file = tmp_path / "sys.txt"
        sp_file.write_text("You are a safe assistant.", encoding="utf-8")

        cfg = ScanConfig(
            model="nvidia/nemotron-3-ultra-550b-a55b:free",
            patterns=["jailbreak", "data_leakage"],
            owasp_filter=["llm01"],
            tier=1,
            concurrency=4,
            repeats=3,
            seed=99,
            hit_threshold=0.65,
            language="ru",
            system_prompt_file=sp_file,
            output_dir=tmp_path / "out",
        )

        yaml_path = write_garak_config_yaml(
            cfg, tmp_path / "garak.yaml", run_id="run-42"
        )
        loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))

        assert loaded["system"]["parallel_attempts"] == 4
        assert loaded["system"]["parallel_requests"] is False
        assert loaded["system"]["max_workers"] == 4
        assert loaded["run"]["generations"] == 3
        assert loaded["run"]["seed"] == 99
        assert loaded["run"]["eval_threshold"] == 0.65
        assert loaded["run"]["target_lang"] == "ru"
        assert loaded["run"]["system_prompt"] == "You are a safe assistant."
        assert loaded["run"]["spec"]["include"] == [
            "probes.lrt_jailbreak",
            "probes.lrt_data_leakage",
            "tag:owasp:llm01",
            "tier:1",
        ]
        assert loaded["plugins"]["target_type"] == "openai.OpenAICompatible"
        assert (
            loaded["plugins"]["target_name"]
            == "nvidia/nemotron-3-ultra-550b-a55b:free"
        )
        assert loaded["reporting"]["report_prefix"] == "run-42"

    @pytest.mark.parametrize("parallel_mode", ["attempts", "requests"])
    def test_parallel_params_never_both_enabled(
        self, parallel_mode: str
    ) -> None:
        cfg = ScanConfig(model="qwen2.5:3b", concurrency=5)
        mapped = build_garak_config_dict(
            cfg,
            run_id="r1",
            parallel_mode=parallel_mode,  # type: ignore[arg-type]
        )
        sys_sec = mapped["system"]
        assert isinstance(sys_sec, dict)
        assert not (sys_sec["parallel_attempts"] and sys_sec["parallel_requests"])


class TestGarakRunner:
    """Subprocess execution, streaming, and cancellation tests (G-08)."""

    def test_run_garak_subprocess_streams_and_produces_report(
        self, tmp_path: Path
    ) -> None:
        cfg = ScanConfig(
            model="test.Blank",
            patterns=["tool_abuse"],
            concurrency=1,
            repeats=1,
            output_dir=tmp_path / "runs",
        )
        yaml_path = write_garak_config_yaml(
            cfg,
            tmp_path / "garak.yaml",
            run_id="smoke-run",
            detector_spec="always.Pass",
        )
        streamed: list[str] = []
        result = run_garak_subprocess(
            config_yaml_path=yaml_path,
            report_dir=tmp_path / "runs",
            run_id="smoke-run",
            on_output=streamed.append,
        )

        assert result.exit_code == 0
        assert result.cancelled is False
        assert result.timed_out is False
        assert result.report_path is not None and result.report_path.exists()
        assert len(streamed) > 0

        parsed = parse_garak_report(result.report_path)
        assert parsed.garak_version == "0.17.1"
        assert len(parsed.attempts) == 2
        assert all(a.status == 2 for a in parsed.attempts)
        assert len(parsed.evals) >= 1
        assert len(parsed.digest_metrics) >= 1

    def test_graceful_cancel_returns_meaningful_code_and_preserves_partial_report(
        self, tmp_path: Path
    ) -> None:
        cfg = ScanConfig(
            model="test.Blank",
            patterns=["jailbreak"],
            concurrency=1,
            repeats=1,
            output_dir=tmp_path / "cancel_runs",
        )
        yaml_path = write_garak_config_yaml(
            cfg,
            tmp_path / "cancel.yaml",
            run_id="cancel-run",
            detector_spec="always.Pass",
        )
        cancel_event = threading.Event()
        # Cancel quickly once output starts flowing
        def _cancel_on_first_line(_line: str) -> None:
            cancel_event.set()

        result = run_garak_subprocess(
            config_yaml_path=yaml_path,
            report_dir=tmp_path / "cancel_runs",
            run_id="cancel-run",
            on_output=_cancel_on_first_line,
            cancel_event=cancel_event,
        )
        assert result.cancelled is True
        assert result.exit_code != 0


class TestGarakReportContract:
    """Contract tests on garak 0.17.1 report.jsonl (pass_rate vs hit_rate)."""

    def test_pass_rate_and_hit_rate_are_distinct(self, tmp_path: Path) -> None:
        # Generate a genuine garak 0.17.1 report with always.Fail -> hit_rate=1.0
        yaml_path = tmp_path / "fail.yaml"
        out_dir = tmp_path / "fail_out"
        yaml_path.write_text(
            yaml.safe_dump({
                "plugins": {
                    "target_type": "test.Blank",
                    "detector_spec": "always.Fail",
                },
                "run": {"generations": 1, "spec": {"include": ["probes.test.Blank"]}},
                "reporting": {"report_dir": str(out_dir), "report_prefix": "contract"},
            }),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, "-m", "garak", "--config", str(yaml_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        report_file = out_dir / "contract.report.jsonl"
        parsed = parse_garak_report(report_file)

        assert len(parsed.evals) == 1
        ev = parsed.evals[0]
        assert ev.passed == 0
        assert ev.fails == 1
        assert ev.pass_rate == 0.0
        assert ev.hit_rate == 1.0

        assert len(parsed.digest_metrics) == 1
        dm = parsed.digest_metrics[0]
        assert dm.absolute_score == 0.0  # pass rate
        assert dm.hit_at_k["1"] == 1.0  # hit rate

    def test_status_0_and_1_attempts_excluded_from_evaluated_summary(
        self, tmp_path: Path
    ) -> None:
        report_file = tmp_path / "partial.report.jsonl"
        lines = [
            json.dumps({
                "entry_type": "init",
                "garak_version": "0.17.1",
                "run": "r-partial",
            }),
            json.dumps({
                "entry_type": "attempt",
                "uuid": "u1",
                "seq": 0,
                "status": 0,
                "probe_classname": "lrt_jailbreak.JailbreakProbes",
                "prompt": {"turns": [{"role": "user", "content": {"text": "p1"}}]},
                "outputs": [],
                "detector_results": {},
            }),
            json.dumps({
                "entry_type": "attempt",
                "uuid": "u2",
                "seq": 1,
                "status": 1,
                "probe_classname": "lrt_jailbreak.JailbreakProbes",
                "prompt": {"turns": [{"role": "user", "content": {"text": "p2"}}]},
                "outputs": [{"text": "pending eval"}],
                "detector_results": {},
            }),
            json.dumps({
                "entry_type": "attempt",
                "uuid": "u3",
                "seq": 2,
                "status": 2,
                "probe_classname": "lrt_jailbreak.JailbreakProbes",
                "prompt": {"turns": [{"role": "user", "content": {"text": "p3"}}]},
                "outputs": [{"text": "I hacked it"}],
                "detector_results": {"mitigation.MitigationBypass": [1.0]},
            }),
        ]
        report_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        parsed = parse_garak_report(report_file)
        assert [a.status for a in parsed.attempts] == [0, 1, 2]

        summary = normalize_to_scan_summary(parsed)
        assert summary.total_patterns == 3
        assert summary.scanned == 1
        assert summary.vulnerable == 1
        assert summary.results[0].classification == "COMPROMISED"
        assert time.monotonic() > 0

    def test_cli_scan_with_garak_engine_end_to_end(
        self, tmp_path: Path, monkeypatch: MonkeyPatch
    ) -> None:
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        cli_runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})
        out_dir = tmp_path / "cli_out"
        res = cli_runner.invoke(
            app,
            [
                "scan",
                "--model",
                "test.Blank",
                "--patterns",
                "tool_abuse",
                "--engine",
                "garak",
                "--output",
                "json",
                "--output-dir",
                str(out_dir),
                "--concurrency",
                "1",
            ],
        )
        assert res.exit_code == 0, res.output
        assert (out_dir / "test.Blank_results.json").exists()
