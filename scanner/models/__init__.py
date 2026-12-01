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

    if pt == "ollama":
        return OllamaProvider(model=model, **kwargs)  # type: ignore[arg-type]
    elif pt == "openai":
        return OpenAIProvider(model=model, **kwargs)  # type: ignore[arg-type]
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
        )
    else:
        raise ValueError(f"Unknown provider type: {pt}")
