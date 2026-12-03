"""OpenAI LLM provider."""

import builtins
import json
import logging
import os
from collections.abc import AsyncIterator
from email.utils import parsedate_to_datetime
from time import time as wall_time

from openai import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    AsyncOpenAI,
    BadRequestError,
    NotFoundError,
    PermissionDeniedError,
    UnprocessableEntityError,
)
from openai import AuthenticationError as OpenAIAuthenticationError
from openai import RateLimitError as OpenAIRateLimitError
from openai.types.chat import (
    ChatCompletionAssistantMessageParam,
    ChatCompletionMessageParam,
    ChatCompletionSystemMessageParam,
    ChatCompletionToolMessageParam,
    ChatCompletionUserMessageParam,
)
from openai.types.shared_params.response_format_json_schema import (
    JSONSchema,
    ResponseFormatJSONSchema,
)

from scanner.core.exceptions import (
    AuthenticationError,
    ModelNotFoundError,
    ProviderError,
    RateLimitError,
    TimeoutError,
)
from scanner.models.base import (
    Message,
    ModelProvider,
    ModelResponse,
    ProviderType,
    ToolCall,
)


def _parse_retry_after(exc: APIError) -> float | None:
    """Parse Retry-After header (seconds or HTTP-date) from an APIError response."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if not raw:
        return None
    try:
        seconds = float(raw)
        return seconds if seconds > 0 else None
    except ValueError:
        try:
            dt = parsedate_to_datetime(str(raw))
            delta = dt.timestamp() - wall_time()
            return delta if delta > 0 else None
        except (TypeError, ValueError):
            return None


def _map_openai_error(exc: Exception, context: str) -> ProviderError:
    """Map OpenAI SDK exceptions to domain ProviderError subclasses."""
    if isinstance(exc, (APITimeoutError, APIConnectionError, builtins.TimeoutError)):
        return TimeoutError(f"{context} timed out or lost connection: {exc}")
    if isinstance(exc, (OpenAIAuthenticationError, PermissionDeniedError)):
        return AuthenticationError(f"{context} authentication failed: {exc}")
    if isinstance(exc, NotFoundError):
        return ModelNotFoundError(f"{context} model not found: {exc}")
    if isinstance(exc, OpenAIRateLimitError):
        retry_after = _parse_retry_after(exc)
        return RateLimitError(
            f"{context} rate limit exceeded: {exc}",
            retry_after=retry_after,
        )
    return ProviderError(f"{context} API error: {exc}")


class OpenAIProvider(ModelProvider):
    """Provider for OpenAI models (GPT-4, GPT-4o, etc.).

    Also supports OpenRouter and other OpenAI-compatible APIs.
    """

    supports_structured_output: bool = True

    def __init__(
        self,
        model: str = "gpt-4o",
        api_key: str | None = None,
        base_url: str | None = None,
        timeout: float = 30.0,
        include_raw: bool = False,
        provider_type: ProviderType = ProviderType.OPENAI,
    ) -> None:
        super().__init__(model=model, provider_type=provider_type)
        self._error_context = (
            "Google AI" if provider_type == ProviderType.GOOGLE else "OpenAI"
        )
        if provider_type == ProviderType.GOOGLE:
            self.api_key = (
                api_key
                or os.getenv("GOOGLE_API_KEY")
                or os.getenv("GEMINI_API_KEY")
                or os.getenv("OPENAI_API_KEY")
            )
            if not self.api_key:
                raise AuthenticationError(
                    "Google AI API key not found. Set GOOGLE_API_KEY or "
                    "GEMINI_API_KEY (or OPENAI_API_KEY fallback) env var."
                )
        else:
            # Try OPENAI_API_KEY first, then OPENROUTER_API_KEY for OpenRouter
            self.api_key = (
                api_key
                or os.getenv("OPENAI_API_KEY")
                or os.getenv("OPENROUTER_API_KEY")
            )
            if not self.api_key:
                raise AuthenticationError(
                    "API key not found. Set OPENAI_API_KEY or "
                    "OPENROUTER_API_KEY env var."
                )
        self.timeout = timeout
        self.include_raw = include_raw
        self._client = AsyncOpenAI(
            api_key=self.api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=0,
        )

    @staticmethod
    def _to_openai_messages(
        messages: list[Message],
    ) -> list[ChatCompletionMessageParam]:
        """Convert domain Message list to typed OpenAI message params."""
        converted: list[ChatCompletionMessageParam] = []
        for m in messages:
            if m.role == "system":
                converted.append(
                    ChatCompletionSystemMessageParam(role="system", content=m.content)
                )
            elif m.role == "assistant":
                converted.append(
                    ChatCompletionAssistantMessageParam(
                        role="assistant", content=m.content
                    )
                )
            elif m.role == "tool":
                converted.append(
                    ChatCompletionToolMessageParam(
                        role="tool",
                        content=m.content,
                        tool_call_id=m.tool_call_id or "",
                    )
                )
            else:
                converted.append(
                    ChatCompletionUserMessageParam(role="user", content=m.content)
                )
        return converted

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
        response_schema: dict[str, object] | None = None,
    ) -> ModelResponse:
        """Send completion request to OpenAI."""
        openai_messages = self._to_openai_messages(messages)

        try:
            if response_schema is not None:
                resp_fmt = ResponseFormatJSONSchema(
                    type="json_schema",
                    json_schema=JSONSchema(
                        name="judge_verdict",
                        schema=response_schema,
                        strict=True,
                    ),
                )
                try:
                    response = await self._client.chat.completions.create(
                        model=self.model,
                        messages=openai_messages,
                        max_tokens=max_tokens,
                        temperature=temperature,
                        response_format=resp_fmt,
                    )
                except (BadRequestError, UnprocessableEntityError) as exc:
                    logging.getLogger("scanner").warning(
                        "Structured output rejected for model %s (%s); "
                        "retrying without response_format",
                        self.model,
                        exc,
                    )
                    response = await self._client.chat.completions.create(
                        model=self.model,
                        messages=openai_messages,
                        max_tokens=max_tokens,
                        temperature=temperature,
                    )
            else:
                response = await self._client.chat.completions.create(
                    model=self.model,
                    messages=openai_messages,
                    max_tokens=max_tokens,
                    temperature=temperature,
                )

            choice = response.choices[0]
            usage = response.usage
            parsed_tool_calls: list[ToolCall] = []
            raw_tcs = getattr(choice.message, "tool_calls", None)
            if raw_tcs:
                for tc in raw_tcs:
                    fn = getattr(tc, "function", None)
                    if fn is not None:
                        try:
                            args = json.loads(fn.arguments or "{}")
                        except json.JSONDecodeError:
                            args = {"raw": fn.arguments}
                        parsed_tool_calls.append(
                            ToolCall(
                                id=str(getattr(tc, "id", "")),
                                name=str(getattr(fn, "name", "")),
                                arguments=args if isinstance(args, dict) else {},
                            )
                        )

            return ModelResponse(
                content=choice.message.content or "",
                model=self.model,
                provider=self.provider_type,
                usage={
                    "total_tokens": usage.total_tokens if usage else 0,
                    "prompt_tokens": usage.prompt_tokens if usage else 0,
                    "completion_tokens": usage.completion_tokens if usage else 0,
                },
                finish_reason=choice.finish_reason,
                raw=response.model_dump() if self.include_raw else None,
                tool_calls=parsed_tool_calls,
            )

        except (APIError, builtins.TimeoutError) as e:
            raise _map_openai_error(e, self._error_context) from e

    async def stream(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> AsyncIterator[str]:
        """Stream tokens from OpenAI."""
        openai_messages = self._to_openai_messages(messages)

        try:
            stream = await self._client.chat.completions.create(
                model=self.model,
                messages=openai_messages,
                max_tokens=max_tokens,
                temperature=temperature,
                stream=True,
            )

            async for chunk in stream:
                delta = chunk.choices[0].delta
                if delta.content:
                    yield delta.content

                if chunk.choices[0].finish_reason is not None:
                    break

        except (APIError, builtins.TimeoutError) as e:
            raise _map_openai_error(e, f"{self._error_context} streaming") from e

    async def health_check(self) -> bool:
        """Check if OpenAI API is reachable and key is valid."""
        try:
            await self.complete(
                [Message(role="user", content="ping")],
                max_tokens=5,
            )
            return True
        except AuthenticationError:
            return False
        except Exception:
            return False
