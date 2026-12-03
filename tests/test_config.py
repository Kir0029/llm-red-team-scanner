"""Tests for layered ScanConfig loading, SecretStr, and --dry-run (D-15)."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.core.config import load_scan_config
from scanner.core.exceptions import ConfigurationError

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})


class TestLayeredConfig:
    """Tests for CLI > env > YAML > defaults precedence."""

    def test_precedence_cli_over_env_over_yaml_over_defaults(
        self, tmp_path: Path
    ) -> None:
        cfg_file = tmp_path / "scanner.yaml"
        cfg_file.write_text(
            """
run:
  target:
    type: openai_compatible
    name: yaml-model
    uri: https://yaml.example.com/v1
    key_env: TARGET_KEY
    rpm: 30
  language: ru
  repeats: 5
  seed: 123
  concurrency: 4
  timeout: 45
  hit_threshold: 0.6
probes:
  include: ["jailbreak", "data_leakage"]
  owasp: ["llm01", "llm07"]
  tier: 2
judge:
  enabled: true
  provider:
    type: openai_compatible
    name: yaml-judge
    key_env: JUDGE_KEY
budget:
  max_requests: 500
  max_tokens: 50000
policy:
  redact: true
reporting:
  formats: [json, sarif]
  out_dir: ./yaml-reports
  fail_on: high
provider_limits:
  gigachat:
    concurrency: 1
    rpm: 30
""",
            encoding="utf-8",
        )

        env = {
            "TARGET_KEY": "sk-super-secret-target-123456",
            "JUDGE_KEY": "sk-super-secret-judge-654321",
            "SCANNER_MODEL": "env-model",
            "SCANNER_TIMEOUT": "60",
            "SCANNER_CONCURRENCY": "6",
        }
        cli_overrides = {
            "model": "cli-model",
            "concurrency": 8,
        }

        cfg = load_scan_config(
            yaml_path=cfg_file,
            cli_overrides=cli_overrides,
            env=env,
        )

        # CLI > env > YAML > defaults
        assert cfg.model == "cli-model"
        assert cfg.concurrency == 8
        assert cfg.timeout == 60  # env over YAML
        assert cfg.language == "ru"  # YAML over default
        assert cfg.repeats == 5
        assert cfg.seed == 123
        assert cfg.hit_threshold == 0.6
        assert cfg.rpm == 30
        assert cfg.base_url == "https://yaml.example.com/v1"
        assert cfg.judge_model == "yaml-judge"
        assert cfg.fail_on == "high"
        assert cfg.budget.max_requests == 500
        assert cfg.budget.max_tokens == 50000
        assert cfg.provider_limits["gigachat"]["rpm"] == 30

        # SecretStr hides secrets in repr, str, and json dump
        assert cfg.api_key is not None
        assert cfg.api_key.get_secret_value() == "sk-super-secret-target-123456"
        assert "sk-super-secret-target-123456" not in repr(cfg)
        assert "sk-super-secret-target-123456" not in str(cfg)
        assert "sk-super-secret-judge-654321" not in str(cfg.model_dump(mode="json"))

    def test_inline_api_key_in_yaml_is_rejected(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "bad.yaml"
        cfg_file.write_text(
            """
run:
  target:
    name: gpt-4o
    api_key: sk-should-fail
""",
            encoding="utf-8",
        )
        with pytest.raises(ConfigurationError, match="must not be stored in YAML"):
            load_scan_config(yaml_path=cfg_file, env={})

    def test_missing_config_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigurationError, match="Config file not found"):
            load_scan_config(yaml_path=tmp_path / "missing.yaml", env={})

    def test_cli_dry_run_with_config(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "scan.yaml"
        cfg_file.write_text(
            """
run:
  target:
    name: ollama/qwen2.5:3b
  repeats: 2
probes:
  include: ["tool_abuse"]
""",
            encoding="utf-8",
        )
        result = runner.invoke(app, ["scan", "--config", str(cfg_file), "--dry-run"])
        assert result.exit_code == 0
        assert "Dry-Run Configuration Preview" in result.output
        assert "ollama/qwen2.5:3b" in result.output
        assert "Estimated requests: 4" in result.output
