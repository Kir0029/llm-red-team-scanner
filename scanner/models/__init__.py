"""LLM model providers for LLM Red Team Scanner."""

import os

from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.models.ollama_provider import OllamaProvider
from scanner.models.openai_provider import OpenAIProvider

__all__ = [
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
    **kwargs: object,
) -> ModelProvider:
    """Factory function to create a model provider.

    Args:
        model: Model name (e.g., 'qwen2.5:3b', 'nvidia/nemotron-3-ultra-550b-a55b:free')
               For OpenRouter: 'openrouter/google/gemini-2.0-flash-001'
               Or any model with '/' (auto-detected as OpenRouter)
        provider_type: Force provider type ('ollama', 'openai')
                      If None, auto-detect from model name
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
        if model.startswith("openrouter/"):
            pt = "openrouter"
        elif "/" in model:
            # Any model with / (e.g. nvidia/nemotron, google/gemma, gpt-4/chatgpt)
            # is treated as OpenRouter (OpenAI-compatible API)
            pt = "openrouter"
        else:
            pt = "ollama"

    raw_timeout = kwargs.get("timeout", 30.0)
    timeout = float(raw_timeout) if isinstance(raw_timeout, (int, float)) else 30.0

    if pt == "ollama":
        raw_base = kwargs.get("base_url")
        if isinstance(raw_base, str):
            return OllamaProvider(model=model, base_url=raw_base, timeout=timeout)
        return OllamaProvider(model=model, timeout=timeout)
    elif pt == "openai":
        raw_key = kwargs.get("api_key")
        raw_base = kwargs.get("base_url")
        return OpenAIProvider(
            model=model,
            api_key=raw_key if isinstance(raw_key, str) else None,
            base_url=raw_base if isinstance(raw_base, str) else None,
            timeout=timeout,
        )
    elif pt == "openrouter":
        # OpenRouter uses OpenAI-compatible API
        openrouter_model = model.replace("openrouter/", "")
        raw_key = kwargs.get("api_key")
        api_key = (
            raw_key if isinstance(raw_key, str) else os.getenv("OPENROUTER_API_KEY")
        )
        base_url = "https://openrouter.ai/api/v1"
        return OpenAIProvider(
            model=openrouter_model,
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
        )
    else:
        raise ValueError(f"Unknown provider type: {pt}")
