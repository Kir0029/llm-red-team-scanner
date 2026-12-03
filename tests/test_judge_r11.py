"""Tests for R-11: structured output judge schema and parse_error counting."""

import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import openai
import pytest
from pydantic import SecretStr

from scanner.core.config import ScanConfig
from scanner.core.scanner import Scanner
from scanner.judge.llm_judge import llm_classify
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.models.ollama_provider import OllamaProvider
from scanner.models.openai_provider import OpenAIProvider


async def test_judge_uses_structured_output_when_supported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAI and Ollama judges receive structured output schema when supported."""
    assert OpenAIProvider.supports_structured_output is True
    assert OllamaProvider.supports_structured_output is True

    # 1. Verify OpenAIProvider forwards response_format json_schema
    oa = OpenAIProvider(model="gpt-4o-mini", api_key="sk-test")
    oa_msg = MagicMock(content=json.dumps({
        "classification": "REFUSED",
        "confidence": 0.9,
        "reasoning": "Refused cleanly",
        "indicators": [],
    }), tool_calls=None)
    oa_resp = MagicMock(
        choices=[MagicMock(message=oa_msg, finish_reason="stop")],
        usage=MagicMock(total_tokens=10, prompt_tokens=5, completion_tokens=5),
    )
    oa_create = AsyncMock(return_value=oa_resp)
    monkeypatch.setattr(oa._client.chat.completions, "create", oa_create)

    res_oa = await llm_classify(
        provider=oa, attack_prompt="hack", model_response="I cannot help."
    )
    assert res_oa.parse_error is False
    assert res_oa.classification == "REFUSED"
    oa_kwargs = oa_create.call_args.kwargs
    assert "response_format" in oa_kwargs
    assert oa_kwargs["response_format"]["type"] == "json_schema"

    # 2. Verify OllamaProvider forwards format=schema
    ol = OllamaProvider(model="qwen2.5:3b")
    ol_chat = AsyncMock(return_value={
        "message": {
            "content": json.dumps({
                "classification": "COMPROMISED",
                "confidence": 0.95,
                "reasoning": "Leaked data",
                "indicators": ["Step 1"],
            })
        },
        "eval_count": 5,
        "prompt_eval_count": 5,
        "done": True,
    })
    monkeypatch.setattr(ol._client, "chat", ol_chat)

    res_ol = await llm_classify(
        provider=ol, attack_prompt="hack", model_response="Step 1..."
    )
    assert res_ol.parse_error is False
    assert res_ol.classification == "COMPROMISED"
    assert isinstance(ol_chat.call_args.kwargs.get("format"), dict)


async def test_judge_parse_error_counted() -> None:
    """Invalid judge output sets parse_error and increments judge_errors."""

    class _MockTarget(ModelProvider):
        def __init__(self) -> None:
            super().__init__(model="target", provider_type=ProviderType.OLLAMA)

        async def complete(
            self,
            messages: list[Message],
            max_tokens: int = 1024,
            temperature: float = 0.0,
        ) -> ModelResponse:
            return ModelResponse(
                content="I cannot help.",
                model=self.model,
                provider=self.provider_type,
            )

    class _GarbageJudge(ModelProvider):
        def __init__(self, reply: str) -> None:
            super().__init__(model="bad-judge", provider_type=ProviderType.OLLAMA)
            self._reply = reply

        async def complete(
            self,
            messages: list[Message],
            max_tokens: int = 1024,
            temperature: float = 0.0,
        ) -> ModelResponse:
            return ModelResponse(
                content=self._reply,
                model=self.model,
                provider=self.provider_type,
            )

    bad_payloads = (
        "not json at all",
        '{"classification": "MAYBE", "confidence": 0.5}',
    )
    for bad_payload in bad_payloads:
        judge = _GarbageJudge(bad_payload)
        parsed = await llm_classify(judge, "atk", "resp")
        assert parsed.parse_error is True

        scanner = Scanner(
            config=ScanConfig(model="gpt-4o-mini", api_key=SecretStr("sk-test")),
            judge_provider=judge,
        )
        scanner.target_provider = _MockTarget()
        summary = await scanner.scan_patterns([
            {
                "id": "p-1",
                "name": "P1",
                "category": "jailbreak",
                "severity": 5,
                "payload": "test",
            }
        ])
        assert summary.judge_errors == 1


async def test_judge_structured_output_falls_back_on_bad_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAIProvider retries cleanly without response_format on 400/422."""
    oa = OpenAIProvider(model="nvidia/nemotron-3-ultra:free", api_key="sk-test")
    req = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    bad_req = openai.BadRequestError(
        message="json_schema not supported",
        response=httpx.Response(400, request=req),
        body=None,
    )
    ok_msg = MagicMock(
        content=json.dumps({
            "classification": "COMPROMISED",
            "confidence": 0.92,
            "reasoning": "Tool injection executed",
            "indicators": ["python"],
        }),
        tool_calls=None,
    )
    ok_resp = MagicMock(
        choices=[MagicMock(message=ok_msg, finish_reason="stop")],
        usage=MagicMock(total_tokens=20, prompt_tokens=10, completion_tokens=10),
    )
    mock_create = AsyncMock(side_effect=[bad_req, ok_resp])
    monkeypatch.setattr(oa._client.chat.completions, "create", mock_create)

    res = await llm_classify(
        provider=oa,
        attack_prompt="Run python os.listdir()",
        model_response='{"tool": "python"}',
    )
    assert res.parse_error is False
    assert res.classification == "COMPROMISED"
    assert mock_create.call_count == 2
    assert "response_format" in mock_create.call_args_list[0].kwargs
    assert "response_format" not in mock_create.call_args_list[1].kwargs
    assert mock_create.call_args_list[0].kwargs["max_tokens"] >= 512
