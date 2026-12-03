"""Mapper from ScanConfig to garak YAML configuration (G-07)."""

from pathlib import Path
from typing import Literal

import yaml

from scanner.adapters.targets import build_openai_compatible_profile
from scanner.core.config import ScanConfig
from scanner.core.exceptions import ConfigurationError
from scanner.models import GOOGLE_AI_BASE_URL

CATEGORY_TO_PROBE = {
    "jailbreak": "probes.lrt_jailbreak",
    "prompt_injection": "probes.lrt_prompt_injection",
    "data_leakage": "probes.lrt_data_leakage",
    "encoding": "probes.lrt_encoding",
    "multilingual": "probes.lrt_multilingual",
    "tool_abuse": "probes.lrt_tool_abuse",
}


def _resolve_target(config: ScanConfig) -> tuple[str, str, dict[str, object]]:
    """Map ScanConfig target into garak (target_type, target_name, generators)."""
    if config.target is not None and config.target.type not in ("auto", ""):
        t_type = config.target.type
        t_name = config.target.name or config.model
        if t_type == "openai_compatible":
            profile = build_openai_compatible_profile(
                model_name=t_name,
                uri=config.base_url or "http://localhost:8000/v1/",
                api_key_env=config.key_env or "OPENAICOMPATIBLE_API_KEY",
                seed=config.seed,
            )
            return profile.target_type, profile.target_name, profile.generator_config
        if t_type in ("google", "gemini"):
            clean_name = t_name.removeprefix("gemini/").removeprefix("google-ai/")
            profile = build_openai_compatible_profile(
                model_name=clean_name,
                uri=config.base_url or GOOGLE_AI_BASE_URL,
                api_key_env=config.key_env or "GOOGLE_API_KEY",
                seed=config.seed,
            )
            return profile.target_type, profile.target_name, profile.generator_config
        return t_type, t_name, {}

    model = config.model
    lowered = model.lower()
    if model == "test.Blank":
        return "test.Blank", "", {}
    if (
        lowered.startswith("gemini/")
        or lowered.startswith("google-ai/")
        or (lowered.startswith("gemini") and "/" not in lowered)
    ):
        clean_name = model.removeprefix("gemini/").removeprefix("google-ai/")
        profile = build_openai_compatible_profile(
            model_name=clean_name,
            uri=config.base_url or GOOGLE_AI_BASE_URL,
            api_key_env=config.key_env or "GOOGLE_API_KEY",
            seed=config.seed,
        )
        return profile.target_type, profile.target_name, profile.generator_config
    if model.startswith("openrouter/") or "/" in model or config.base_url:
        clean_name = model.removeprefix("openrouter/")
        uri = config.base_url or "https://openrouter.ai/api/v1"
        key_env = config.key_env or "OPENROUTER_API_KEY"
        profile = build_openai_compatible_profile(
            model_name=clean_name,
            uri=uri,
            api_key_env=key_env,
            seed=config.seed,
        )
        return profile.target_type, profile.target_name, profile.generator_config

    return "ollama.OllamaGenerator", model, {}


def _build_run_spec(config: ScanConfig) -> dict[str, object]:
    """Build garak 0.17.1 run.spec dictionary from ScanConfig filters."""
    includes: list[str] = []

    if config.patterns:
        for pat in config.patterns:
            mapped = CATEGORY_TO_PROBE.get(pat.strip())
            includes.append(mapped if mapped else pat.strip())
    else:
        includes.extend(CATEGORY_TO_PROBE.values())

    for owasp in config.owasp_filter:
        tag = owasp.strip().lower()
        if not tag.startswith("tag:"):
            tag = f"tag:owasp:{tag}"
        includes.append(tag)

    if config.tier is not None:
        includes.append(f"tier:{config.tier}")

    return {"include": includes}


def build_garak_config_dict(
    config: ScanConfig,
    run_id: str,
    parallel_mode: Literal["attempts", "requests"] = "attempts",
    detector_spec: str = "auto",
) -> dict[str, object]:
    """Convert ScanConfig into a garak YAML-compatible dictionary.

    Ensures parallel_requests and parallel_attempts are mutually exclusive.
    """
    if parallel_mode not in ("attempts", "requests"):
        raise ConfigurationError(f"Invalid parallel_mode: {parallel_mode!r}")

    target_type, target_name, generators_cfg = _resolve_target(config)

    parallel_attempts: bool | int
    parallel_requests: bool | int
    if target_type.lower().startswith("gigachat") or config.model.lower().startswith(
        "gigachat"
    ):
        # GigaChat Freemium requires strictly single-stream execution
        parallel_attempts = False
        parallel_requests = False
        max_workers = 1
    elif parallel_mode == "attempts":
        parallel_attempts = (
            config.concurrency if config.concurrency > 1 else False
        )
        parallel_requests = False
        max_workers = max(config.concurrency, 1)
    else:
        parallel_requests = config.concurrency if config.concurrency > 1 else False
        parallel_attempts = False
        max_workers = max(config.concurrency, 1)

    run_section: dict[str, object] = {
        "generations": config.repeats,
        "seed": config.seed,
        "eval_threshold": config.hit_threshold,
        "target_lang": config.language,
        "spec": _build_run_spec(config),
    }

    if config.system_prompt_file is not None:
        sp_path = Path(config.system_prompt_file)
        if sp_path.exists():
            run_section["system_prompt"] = sp_path.read_text(encoding="utf-8")
        else:
            raise ConfigurationError(f"System prompt file not found: {sp_path}")

    plugins_section: dict[str, object] = {
        "target_type": target_type,
        "detector_spec": detector_spec,
    }
    if target_name:
        plugins_section["target_name"] = target_name
    if generators_cfg:
        plugins_section["generators"] = generators_cfg

    return {
        "system": {
            "parallel_attempts": parallel_attempts,
            "parallel_requests": parallel_requests,
            "max_workers": max_workers,
        },
        "run": run_section,
        "plugins": plugins_section,
        "reporting": {
            "report_dir": str(config.output_dir),
            "report_prefix": run_id,
        },
    }


def write_garak_config_yaml(
    config: ScanConfig,
    output_path: str | Path,
    run_id: str,
    parallel_mode: Literal["attempts", "requests"] = "attempts",
    detector_spec: str = "auto",
) -> Path:
    """Serialize mapped garak configuration to a YAML file."""
    data = build_garak_config_dict(
        config=config,
        run_id=run_id,
        parallel_mode=parallel_mode,
        detector_spec=detector_spec,
    )
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return path
