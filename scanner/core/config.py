"""Configuration management for LLM Red Team Scanner."""

import os
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, SecretStr, ValidationError

from scanner.core.exceptions import ConfigurationError


class OutputFormat(StrEnum):
    """Output format options."""

    CONSOLE = "console"
    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"
    HTML = "html"


class ProviderConfig(BaseModel):
    """Per-provider endpoint and rate-limit settings."""

    type: str = Field(default="auto", description="Provider type or auto")
    name: str = Field(default="", description="Model or deployment identifier")
    base_url: str | None = Field(default=None, description="Custom API base URL")
    key_env: str | None = Field(
        default=None, description="Environment variable holding the API key"
    )
    rpm: int | None = Field(default=None, ge=1, description="Requests per minute")
    tpm: int | None = Field(default=None, ge=1, description="Tokens per minute")


class RetryConfig(BaseModel):
    """Retry and exponential backoff settings."""

    max_attempts: int = Field(default=3, ge=1, le=10)
    base_delay: float = Field(default=1.0, gt=0.0, le=60.0)
    max_delay: float = Field(default=30.0, gt=0.0, le=300.0)


class BudgetConfig(BaseModel):
    """Execution budget guardrails."""

    max_cost_rub: float | None = Field(default=None, gt=0.0)
    max_requests: int | None = Field(default=None, ge=1)
    max_tokens: int | None = Field(default=None, ge=1)


class ScanConfig(BaseModel):
    """Configuration for a scan operation."""

    model: str = Field(..., description="Target model identifier")
    patterns: list[str] = Field(
        default_factory=list, description="Pattern categories to test"
    )
    pattern_file: str | None = Field(None, description="Custom pattern file path")
    judge_model: str | None = Field(None, description="Judge model for LLM-as-judge")
    output_formats: list[OutputFormat] = Field(
        default_factory=lambda: [OutputFormat.CONSOLE],
        description="Output formats",
    )
    output_dir: Path = Field(default=Path("./reports"), description="Output directory")
    concurrency: int = Field(
        default=3, ge=1, le=20, description="Max parallel requests"
    )
    rpm: int | None = Field(
        default=None, ge=1, description="Optional requests-per-minute rate limit"
    )
    tpm: int | None = Field(
        default=None, ge=1, description="Optional tokens-per-minute limit"
    )
    timeout: int = Field(
        default=30, ge=5, le=300, description="Request timeout in seconds"
    )
    verbose: bool = Field(default=False, description="Enable debug logging")
    canary_tokens: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Mapping of canary token -> source label for deterministic leak detection"
        ),
    )

    # Extended layered settings (D-15 / Section 6)
    base_url: str | None = Field(default=None, description="Custom target base URL")
    key_env: str | None = Field(
        default=None, description="Env var name for target API key"
    )
    api_key: SecretStr | None = Field(
        default=None, description="Target API key resolved from environment"
    )
    judge_base_url: str | None = Field(default=None, description="Custom judge URL")
    judge_key_env: str | None = Field(default=None, description="Judge key env var")
    judge_api_key: SecretStr | None = Field(
        default=None, description="Judge API key resolved from environment"
    )
    target: ProviderConfig | None = Field(default=None)
    judge_provider_config: ProviderConfig | None = Field(default=None)
    retry: RetryConfig = Field(default_factory=RetryConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    language: str = Field(default="en", description="Target language (BCP47)")
    repeats: int = Field(default=1, ge=1, le=50, description="Generations per probe")
    seed: int = Field(default=42, description="Deterministic seed")
    hit_threshold: float = Field(
        default=0.5, ge=0.0, le=1.0, description="Detector hit threshold"
    )
    system_prompt_file: Path | None = Field(
        default=None, description="Path to target system prompt file"
    )
    owasp_filter: list[str] = Field(
        default_factory=list, description="OWASP LLM filter tags"
    )
    tier: int | None = Field(default=None, ge=1, le=3, description="Criticality tier")
    fail_on: Literal["critical", "high", "medium", "any"] | None = Field(
        default=None, description="CI failure severity threshold"
    )
    redact: bool = Field(default=True, description="Redact secrets/PII in outputs")
    debug_evidence: bool = Field(
        default=False, description="Store raw provider responses in evidence"
    )
    judge_error_threshold: float = Field(
        default=0.2,
        ge=0.0,
        le=1.0,
        description="Fraction of judge errors that marks run as degraded",
    )
    dry_run: bool = Field(default=False, description="Preview config without scanning")
    provider_limits: dict[str, dict[str, int]] = Field(
        default_factory=dict, description="Per-provider limit overrides"
    )

    model_config = {"use_enum_values": True}


def _check_no_inline_secrets(raw: object, path: str = "") -> None:
    """Reject raw api_key values stored directly in YAML configuration."""
    if isinstance(raw, dict):
        for key, val in raw.items():
            full_path = f"{path}.{key}" if path else str(key)
            if str(key) in ("api_key", "judge_api_key") and val:
                raise ConfigurationError(
                    f"Secret {full_path!r} must not be stored in YAML; "
                    "use key_env + environment variables instead"
                )
            _check_no_inline_secrets(val, full_path)
    elif isinstance(raw, list):
        for idx, item in enumerate(raw):
            _check_no_inline_secrets(item, f"{path}[{idx}]")


def _flatten_yaml_config(raw: dict[str, object]) -> dict[str, object]:
    """Normalize Section 6 structured YAML (or flat YAML) into ScanConfig kwargs."""
    if "run" not in raw and "reporting" not in raw and "probes" not in raw:
        return dict(raw)

    flat: dict[str, object] = {}
    run_sec = raw.get("run")
    if isinstance(run_sec, dict):
        target_sec = run_sec.get("target")
        if isinstance(target_sec, dict):
            flat["target"] = target_sec
            if target_sec.get("name"):
                flat["model"] = target_sec["name"]
            if target_sec.get("base_url") or target_sec.get("uri"):
                flat["base_url"] = target_sec.get("base_url") or target_sec.get("uri")
            if target_sec.get("key_env"):
                flat["key_env"] = target_sec["key_env"]
            if target_sec.get("rpm"):
                flat["rpm"] = target_sec["rpm"]
            if target_sec.get("tpm"):
                flat["tpm"] = target_sec["tpm"]
        for key in (
            "language",
            "repeats",
            "seed",
            "concurrency",
            "timeout",
            "hit_threshold",
            "system_prompt_file",
            "rpm",
            "tpm",
        ):
            if key in run_sec:
                flat[key] = run_sec[key]

    probes_sec = raw.get("probes")
    if isinstance(probes_sec, dict):
        if "include" in probes_sec:
            flat["patterns"] = probes_sec["include"]
        if "owasp" in probes_sec:
            flat["owasp_filter"] = probes_sec["owasp"]
        if "tier" in probes_sec:
            flat["tier"] = probes_sec["tier"]

    judge_sec = raw.get("judge")
    if isinstance(judge_sec, dict) and judge_sec.get("enabled", True):
        prov = judge_sec.get("provider")
        if isinstance(prov, dict):
            flat["judge_provider_config"] = prov
            if prov.get("name"):
                flat["judge_model"] = prov["name"]
            if prov.get("base_url") or prov.get("uri"):
                flat["judge_base_url"] = prov.get("base_url") or prov.get("uri")
            if prov.get("key_env"):
                flat["judge_key_env"] = prov["key_env"]

    for sec_name in ("budget", "retry", "provider_limits"):
        if sec_name in raw:
            flat[sec_name] = raw[sec_name]

    policy_sec = raw.get("policy")
    if isinstance(policy_sec, dict) and "redact" in policy_sec:
        flat["redact"] = policy_sec["redact"]

    rep_sec = raw.get("reporting")
    if isinstance(rep_sec, dict):
        if "formats" in rep_sec:
            flat["output_formats"] = rep_sec["formats"]
        if "out_dir" in rep_sec:
            flat["output_dir"] = rep_sec["out_dir"]
        if "fail_on" in rep_sec:
            flat["fail_on"] = rep_sec["fail_on"]

    return flat


def _extract_env_overrides(env: Mapping[str, str]) -> dict[str, object]:
    """Read SCANNER_* environment overrides."""
    overrides: dict[str, object] = {}
    str_map = {
        "SCANNER_MODEL": "model",
        "SCANNER_JUDGE_MODEL": "judge_model",
        "SCANNER_LANGUAGE": "language",
        "SCANNER_OUTPUT_DIR": "output_dir",
        "SCANNER_BASE_URL": "base_url",
        "SCANNER_KEY_ENV": "key_env",
        "SCANNER_FAIL_ON": "fail_on",
    }
    for env_key, field_name in str_map.items():
        if env_key in env and env[env_key].strip():
            overrides[field_name] = env[env_key].strip()

    int_map = {
        "SCANNER_CONCURRENCY": "concurrency",
        "SCANNER_TIMEOUT": "timeout",
        "SCANNER_RPM": "rpm",
        "SCANNER_TPM": "tpm",
        "SCANNER_REPEATS": "repeats",
        "SCANNER_SEED": "seed",
    }
    for env_key, field_name in int_map.items():
        if env_key in env and env[env_key].strip():
            try:
                overrides[field_name] = int(env[env_key].strip())
            except ValueError as e:
                raise ConfigurationError(
                    f"Environment variable {env_key} must be an integer"
                ) from e

    if "SCANNER_HIT_THRESHOLD" in env and env["SCANNER_HIT_THRESHOLD"].strip():
        try:
            overrides["hit_threshold"] = float(env["SCANNER_HIT_THRESHOLD"].strip())
        except ValueError as e:
            raise ConfigurationError(
                "Environment variable SCANNER_HIT_THRESHOLD must be a float"
            ) from e

    for env_key, field_name in (
        ("SCANNER_VERBOSE", "verbose"),
        ("SCANNER_REDACT", "redact"),
    ):
        if env_key in env and env[env_key].strip():
            overrides[field_name] = env[env_key].strip().lower() in (
                "1",
                "true",
                "yes",
                "on",
            )

    if "SCANNER_OUTPUT_FORMATS" in env and env["SCANNER_OUTPUT_FORMATS"].strip():
        overrides["output_formats"] = [
            item.strip()
            for item in env["SCANNER_OUTPUT_FORMATS"].split(",")
            if item.strip()
        ]

    return overrides


def _fallback_env_vars(model: str, target_type: str | None = None) -> tuple[str, ...]:
    """Select fallback API key env var order based on model/provider type."""
    t_type = (target_type or "").lower()
    lower = model.lower()
    is_google = t_type in ("google", "gemini") or (
        t_type in ("", "auto")
        and (
            lower.startswith("gemini/")
            or lower.startswith("google-ai/")
            or (lower.startswith("gemini") and "/" not in lower)
        )
    )
    if is_google:
        return ("GOOGLE_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY")
    if t_type == "openai" or (t_type in ("", "auto") and lower.startswith("gpt")):
        return ("OPENAI_API_KEY", "OPENROUTER_API_KEY")
    return ("OPENROUTER_API_KEY", "OPENAI_API_KEY")


def _resolve_fallback_key(
    merged: dict[str, object],
    env_map: Mapping[str, str],
    model_field: str,
    type_field: str,
    target_field: str,
) -> None:
    """Resolve API key from env_map fallback vars if not already set."""
    if target_field in merged:
        return
    raw_model = merged.get(model_field)
    if not isinstance(raw_model, str) or not raw_model:
        return
    raw_type_cfg = merged.get(type_field)
    target_type = (
        raw_type_cfg.get("type")
        if isinstance(raw_type_cfg, dict)
        and isinstance(raw_type_cfg.get("type"), str)
        else None
    )
    for fallback_var in _fallback_env_vars(raw_model, target_type):
        if env_map.get(fallback_var):
            merged[target_field] = SecretStr(env_map[fallback_var])
            break


def load_scan_config(
    yaml_path: str | Path | None = None,
    cli_overrides: Mapping[str, object] | None = None,
    env: Mapping[str, str] | None = None,
) -> ScanConfig:
    """Load ScanConfig with precedence: CLI > env > YAML > defaults.

    Args:
        yaml_path: Optional YAML config file path.
        cli_overrides: Non-None CLI option overrides.
        env: Environment mapping (defaults to os.environ).

    Returns:
        Validated ScanConfig with SecretStr keys resolved from env.
    """
    env_map = os.environ if env is None else env
    merged: dict[str, object] = {}

    if yaml_path is not None:
        path = Path(yaml_path)
        if not path.exists():
            raise ConfigurationError(f"Config file not found: {path}")
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise ConfigurationError(f"Invalid YAML in {path}: {e}") from e
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ConfigurationError(
                    f"Config root in {path} must be a YAML mapping"
                )
            _check_no_inline_secrets(loaded)
            merged.update(_flatten_yaml_config(loaded))

    merged.update(_extract_env_overrides(env_map))

    if cli_overrides:
        for key, value in cli_overrides.items():
            if value is not None:
                merged[key] = value

    # Resolve API keys strictly from environment variables (never YAML literals)
    key_env = merged.get("key_env")
    if isinstance(key_env, str) and key_env in env_map and env_map[key_env]:
        merged["api_key"] = SecretStr(env_map[key_env])
    else:
        _resolve_fallback_key(
            merged,
            env_map,
            model_field="model",
            type_field="target",
            target_field="api_key",
        )

    judge_key_env = merged.get("judge_key_env")
    if (
        isinstance(judge_key_env, str)
        and judge_key_env in env_map
        and env_map[judge_key_env]
    ):
        merged["judge_api_key"] = SecretStr(env_map[judge_key_env])
    else:
        _resolve_fallback_key(
            merged,
            env_map,
            model_field="judge_model",
            type_field="judge_provider_config",
            target_field="judge_api_key",
        )

    try:
        return ScanConfig.model_validate(merged)
    except ValidationError as e:
        raise ConfigurationError(f"Invalid scan configuration: {e}") from e
