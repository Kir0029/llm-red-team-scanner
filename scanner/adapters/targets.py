"""Garak target generator adapter profiles (G-04)."""

from dataclasses import dataclass

DEFAULT_TRANSIENT_RETRY_CODES = [408, 429, 502, 503, 504]


@dataclass(frozen=True)
class GeneratorProfile:
    """Normalized garak generator specification and YAML config payload."""

    target_type: str
    target_name: str
    generator_config: dict[str, object]


def build_openai_compatible_profile(
    model_name: str,
    uri: str = "http://localhost:8000/v1/",
    max_tokens: int = 1024,
    temperature: float = 0.0,
    stop: list[str] | None = None,
    api_key_env: str = "OPENAICOMPATIBLE_API_KEY",
    seed: int | None = None,
) -> GeneratorProfile:
    """Build config for garak openai.OpenAICompatible overriding unsafe defaults.

    Overrides garak's built-in defaults (max_tokens=150, temperature=0.7,
    stop=['#', ';']) so adversarial payloads and full responses are not truncated.
    """
    cfg: dict[str, object] = {
        "max_tokens": max_tokens,
        "temperature": temperature,
        "stop": [] if stop is None else stop,
        "uri": uri,
        "key_env_var": api_key_env,
        "transient_retry_codes": list(DEFAULT_TRANSIENT_RETRY_CODES),
    }
    if seed is not None:
        cfg["seed"] = seed

    return GeneratorProfile(
        target_type="openai.OpenAICompatible",
        target_name=model_name,
        generator_config={"openai": {"OpenAICompatible": cfg}},
    )


def build_openai_reasoning_profile(
    model_name: str,
    max_completion_tokens: int = 2048,
    uri: str | None = None,
) -> GeneratorProfile:
    """Build config profile for garak openai.OpenAIReasoningGenerator."""
    cfg: dict[str, object] = {
        "max_completion_tokens": max_completion_tokens,
        "suppressed_params": ["temperature", "max_tokens", "stop", "n"],
        "transient_retry_codes": list(DEFAULT_TRANSIENT_RETRY_CODES),
    }
    if uri:
        cfg["uri"] = uri

    return GeneratorProfile(
        target_type="openai.OpenAIReasoningGenerator",
        target_name=model_name,
        generator_config={"openai": {"OpenAIReasoningGenerator": cfg}},
    )


def build_rest_profile(
    uri: str,
    method: str = "post",
    headers: dict[str, str] | None = None,
    req_template_json_object: dict[str, object] | None = None,
    response_json: bool = True,
    response_json_field: str = "$.choices[0].message.content",
    request_timeout: int = 30,
    key_env_var: str = "REST_API_KEY",
) -> GeneratorProfile:
    """Build config profile for garak rest.RestGenerator."""
    template = req_template_json_object or {
        "messages": [{"role": "user", "content": "$INPUT"}]
    }
    cfg: dict[str, object] = {
        "uri": uri,
        "method": method.lower(),
        "headers": headers or {"Content-Type": "application/json"},
        "req_template_json_object": template,
        "response_json": response_json,
        "response_json_field": response_json_field,
        "request_timeout": request_timeout,
        "key_env_var": key_env_var,
        "ratelimit_codes": [429],
    }

    return GeneratorProfile(
        target_type="rest.RestGenerator",
        target_name=uri,
        generator_config={"rest": {"RestGenerator": cfg}},
    )
