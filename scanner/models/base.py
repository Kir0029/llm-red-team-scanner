"""Abstract base provider and message/tool-calling contracts for LLM models."""

import json
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal

MessageRole = Literal["system", "user", "assistant", "tool"]


class ProviderType(StrEnum):
    """Supported LLM provider types."""

    OLLAMA = "ollama"
    OPENAI = "openai"
    GIGACHAT = "gigachat"
    GOOGLE = "google"


@dataclass
class ToolCall:
    """Normalized tool/function call emitted by a model."""

    id: str
    name: str
    arguments: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Serialize ToolCall to OpenAI-compatible dictionary."""
        return {
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": json.dumps(self.arguments, ensure_ascii=False),
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "ToolCall":
        """Deserialize ToolCall from OpenAI-compatible or flat dictionary."""
        fn = data.get("function")
        if isinstance(fn, dict):
            name = str(fn.get("name", ""))
            raw_args = fn.get("arguments", {})
        else:
            name = str(data.get("name", ""))
            raw_args = data.get("arguments", {})

        if isinstance(raw_args, str):
            try:
                parsed = json.loads(raw_args)
                args: dict[str, object] = parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                args = {"raw": raw_args}
        elif isinstance(raw_args, dict):
            args = {str(k): v for k, v in raw_args.items()}
        else:
            args = {}

        return cls(
            id=str(data.get("id", "")),
            name=name,
            arguments=args,
        )


@dataclass
class Message:
    """Chat message supporting system, user, assistant, and tool roles."""

    role: MessageRole
    content: str
    tool_call_id: str | None = None
    name: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        """Serialize Message to dictionary."""
        data: dict[str, object] = {"role": self.role, "content": self.content}
        if self.tool_call_id is not None:
            data["tool_call_id"] = self.tool_call_id
        if self.name is not None:
            data["name"] = self.name
        if self.tool_calls:
            data["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "Message":
        """Deserialize Message from dictionary."""
        raw_role = str(data.get("role", "user"))
        role: MessageRole
        if raw_role == "system":
            role = "system"
        elif raw_role == "assistant":
            role = "assistant"
        elif raw_role == "tool":
            role = "tool"
        elif raw_role == "user":
            role = "user"
        else:
            raise ValueError(f"Unsupported message role: {raw_role!r}")

        raw_tcs = data.get("tool_calls", [])
        tcs = (
            [ToolCall.from_dict(tc) for tc in raw_tcs if isinstance(tc, dict)]
            if isinstance(raw_tcs, list)
            else []
        )
        raw_tc_id = data.get("tool_call_id")
        raw_name = data.get("name")
        return cls(
            role=role,
            content=str(data.get("content", "")),
            tool_call_id=str(raw_tc_id) if raw_tc_id is not None else None,
            name=str(raw_name) if raw_name is not None else None,
            tool_calls=tcs,
        )


@dataclass
class ModelResponse:
    """Response from an LLM provider."""

    content: str
    model: str
    provider: ProviderType
    usage: dict[str, int] = field(default_factory=dict)
    finish_reason: str | None = None
    raw: dict[str, object] | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_results: list[dict[str, object]] = field(default_factory=list)


class ModelProvider(ABC):
    """Abstract base class for LLM providers.

    All providers must implement the `complete` method.
    Streaming is optional.
    """

    supports_structured_output: bool = False

    def __init__(self, model: str, provider_type: ProviderType) -> None:
        self.model = model
        self.provider_type = provider_type

    @abstractmethod
    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
        response_schema: dict[str, object] | None = None,
    ) -> ModelResponse:
        """Send a completion request to the model."""
        ...

    async def stream(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> AsyncIterator[str]:
        """Stream completion tokens from the model."""
        response = await self.complete(messages, max_tokens, temperature)
        yield response.content

    async def health_check(self) -> bool:
        """Check if the provider is available."""
        try:
            await self.complete(
                [Message(role="user", content="ping")],
                max_tokens=10,
                temperature=0.0,
            )
            return True
        except Exception:
            return False
