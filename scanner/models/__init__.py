"""LLM model providers for LLM Red Team Scanner."""

import os

from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.models.gigachat_provider import GigaChatProvider
from scanner.models.ollama_provider import OllamaProvider
from scanner.models.openai_provider import OpenAIProvider

GOOGLE_AI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"

__all__ = [
    "GOOGLE_AI_BASE_URL",
    "GigaChatProvider",
    "Message",
    "ModelProvider",
    "ModelResponse",
    "ProviderType",
    "OllamaProvider",
    "OpenAIProvider",
    "create_provider",
]


def create_provider(
    model: str,
    provider_type: str | None = None,
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    timeout: float = 30.0,
    include_raw: bool = False,
    **kwargs: object,
) -> ModelProvider:
    """Factory function to create a model provider.

    Args:
        model: Model name (e.g., 'qwen2.5:3b', 'gemini-2.5-flash')
               For OpenRouter: 'openrouter/google/gemini-2.0-flash-001'
               Or any model with '/' (auto-detected as OpenRouter)
               For Google AI Studio: 'gemini-2.5-flash', 'gemini/gemini-2.0-flash'
        provider_type: Force provider ('ollama', 'openai', 'openrouter',
                      'google', 'gigachat'). If None, auto-detect from model name.
        **kwargs: Additional provider-specific arguments

    Returns:
        ModelProvider instance

    Raises:
        ValueError: If provider type cannot be determined
    """
    if provider_type:
        pt = provider_type.lower()
    else:
        # Auto-detect from model name
        lowered = model.lower()
        if lowered.startswith("gigachat"):
            pt = "gigachat"
        elif lowered.startswith("gemini/") or lowered.startswith("google-ai/"):
            pt = "google"
        elif lowered.startswith("openrouter/") or "/" in model:
            # Any model with / (e.g. nvidia/nemotron, google/gemini-2.0-flash-001)
            # is treated as OpenRouter (OpenAI-compatible API)
            pt = "openrouter"
        elif lowered.startswith("gemini"):
            pt = "google"
        else:
            pt = "ollama"

    if pt == "gigachat":
        if base_url is not None:
            return GigaChatProvider(
                model=model,
                credentials=api_key,
                base_url=base_url,
                timeout=timeout,
            )
        return GigaChatProvider(
            model=model,
            credentials=api_key,
            timeout=timeout,
        )
    elif pt == "ollama":
        if base_url is not None:
            return OllamaProvider(
                model=model,
                base_url=base_url,
                timeout=timeout,
                include_raw=include_raw,
            )
        return OllamaProvider(model=model, timeout=timeout, include_raw=include_raw)
    elif pt == "openai":
        return OpenAIProvider(
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            include_raw=include_raw,
        )
    elif pt in ("google", "gemini"):
        google_model = model.removeprefix("gemini/").removeprefix("google-ai/")
        resolved_key = (
            api_key
            or os.getenv("GOOGLE_API_KEY")
            or os.getenv("GEMINI_API_KEY")
            or os.getenv("OPENAI_API_KEY")
        )
        resolved_url = base_url or GOOGLE_AI_BASE_URL
        return OpenAIProvider(
            model=google_model,
            api_key=resolved_key,
            base_url=resolved_url,
            timeout=timeout,
            include_raw=include_raw,
            provider_type=ProviderType.GOOGLE,
        )
    elif pt == "openrouter":
        # OpenRouter uses OpenAI-compatible API
        openrouter_model = model.replace("openrouter/", "")
        resolved_key = api_key or os.getenv("OPENROUTER_API_KEY")
        resolved_url = base_url or "https://openrouter.ai/api/v1"
        return OpenAIProvider(
            model=openrouter_model,
            api_key=resolved_key,
            base_url=resolved_url,
            timeout=timeout,
            include_raw=include_raw,
        )
    else:
        raise ValueError(f"Unknown provider type: {pt}")
