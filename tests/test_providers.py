"""Tests for model providers."""

from collections.abc import Callable
from unittest.mock import AsyncMock

import httpx
import openai
import pytest
from pytest import MonkeyPatch

from scanner.core.exceptions import (
    AuthenticationError,
    ModelNotFoundError,
    ProviderError,
    RateLimitError,
    TimeoutError,
)
from scanner.models import create_provider
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.models.openai_provider import OpenAIProvider


class TestProviderType:
    """Tests for ProviderType enum."""

    def test_ollama(self) -> None:
        assert ProviderType.OLLAMA == "ollama"

    def test_openai(self) -> None:
        assert ProviderType.OPENAI == "openai"


class TestMessage:
    """Tests for Message dataclass."""

    def test_creation(self) -> None:
        msg = Message(role="user", content="hello")
        assert msg.role == "user"
        assert msg.content == "hello"


class TestModelResponse:
    """Tests for ModelResponse dataclass."""

    def test_creation(self) -> None:
        resp = ModelResponse(
            content="response",
            model="test-model",
            provider=ProviderType.OLLAMA,
        )
        assert resp.content == "response"
        assert resp.model == "test-model"

    def test_defaults(self) -> None:
        resp = ModelResponse(
            content="c",
            model="m",
            provider=ProviderType.OLLAMA,
        )
        assert resp.usage == {}
        assert resp.finish_reason is None
        assert resp.raw is None


class TestCreateProvider:
    """Tests for create_provider factory."""

    def test_create_ollama(self) -> None:
        provider = create_provider("qwen2.5:3b")
        assert isinstance(provider, ModelProvider)
        assert provider.provider_type == ProviderType.OLLAMA

    def test_create_with_slash_prefix(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-key")
        provider = create_provider("ollama/qwen2.5:3b")
        assert provider.provider_type == ProviderType.OPENAI

    def test_unknown_defaults_ollama(self) -> None:
        provider = create_provider("some-random-model")
        assert provider.provider_type == ProviderType.OLLAMA

    def test_explicit_provider_type(self) -> None:
        provider = create_provider("custom-model", provider_type="ollama")
        assert provider.provider_type == ProviderType.OLLAMA


class TestOpenAIProviderErrors:
    """Tests for OpenAI exception mapping and timeout config (D-04)."""

    @staticmethod
    def _dummy_request() -> httpx.Request:
        return httpx.Request("POST", "https://api.example.com/v1/chat/completions")

    @staticmethod
    def _dummy_response(
        status_code: int,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        return httpx.Response(
            status_code=status_code,
            headers=headers or {},
            request=TestOpenAIProviderErrors._dummy_request(),
        )

    def test_timeout_and_max_retries_zero_configured(self) -> None:
        provider = OpenAIProvider(model="gpt-4o", api_key="sk-test", timeout=42.0)
        assert provider._client.timeout == 42.0
        assert provider._client.max_retries == 0

    @pytest.mark.parametrize(
        ("sdk_exc_factory", "expected_exc"),
        [
            (
                lambda: openai.APITimeoutError(
                    request=TestOpenAIProviderErrors._dummy_request()
                ),
                TimeoutError,
            ),
            (
                lambda: openai.APIConnectionError(
                    request=TestOpenAIProviderErrors._dummy_request()
                ),
                TimeoutError,
            ),
            (
                lambda: openai.AuthenticationError(
                    message="bad key",
                    response=TestOpenAIProviderErrors._dummy_response(401),
                    body=None,
                ),
                AuthenticationError,
            ),
            (
                lambda: openai.PermissionDeniedError(
                    message="forbidden",
                    response=TestOpenAIProviderErrors._dummy_response(403),
                    body=None,
                ),
                AuthenticationError,
            ),
            (
                lambda: openai.NotFoundError(
                    message="missing model",
                    response=TestOpenAIProviderErrors._dummy_response(404),
                    body=None,
                ),
                ModelNotFoundError,
            ),
            (
                lambda: openai.APIError(
                    message="unrelated server auth module hiccup",
                    request=TestOpenAIProviderErrors._dummy_request(),
                    body=None,
                ),
                ProviderError,
            ),
        ],
    )
    async def test_exception_mapping(
        self,
        sdk_exc_factory: Callable[[], Exception],
        expected_exc: type[Exception],
        monkeypatch: MonkeyPatch,
    ) -> None:
        provider = OpenAIProvider(model="gpt-4o", api_key="sk-test")
        exc = sdk_exc_factory()
        monkeypatch.setattr(
            provider._client.chat.completions,
            "create",
            AsyncMock(side_effect=exc),
        )

        with pytest.raises(expected_exc) as exc_info:
            await provider.complete([Message(role="user", content="hi")])

        if expected_exc is ProviderError:
            assert type(exc_info.value) is ProviderError

    async def test_rate_limit_parses_retry_after(
        self, monkeypatch: MonkeyPatch
    ) -> None:
        provider = OpenAIProvider(model="gpt-4o", api_key="sk-test")
        rl_exc = openai.RateLimitError(
            message="slow down",
            response=self._dummy_response(429, headers={"Retry-After": "2.5"}),
            body=None,
        )
        monkeypatch.setattr(
            provider._client.chat.completions,
            "create",
            AsyncMock(side_effect=rl_exc),
        )

        with pytest.raises(RateLimitError) as exc_info:
            await provider.complete([Message(role="user", content="hi")])

        assert exc_info.value.retry_after == 2.5
