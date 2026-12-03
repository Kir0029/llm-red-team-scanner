"""Tests for R-12: per-provider RPM/TPM rate limiters and GigaChat concurrency=1."""

import asyncio
import time

import pytest

from scanner.core.config import ScanConfig
from scanner.core.scanner import Scanner
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.utils.rate_limiter import RateLimiter


async def test_concurrency_and_rps_independent() -> None:
    """20 parallel acquires at 5/sec must burst cleanly across 4 windows."""
    limiter = RateLimiter(max_requests=5, window_seconds=0.1)
    start = time.monotonic()
    await asyncio.gather(*(limiter.acquire() for _ in range(20)))
    elapsed = time.monotonic() - start
    # 20 requests at 5 per 0.1s -> ~0.3s, well below serialized ~2s+
    assert elapsed >= 0.25
    assert elapsed < 1.0


async def test_gigachat_single_stream_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scanner must force effective concurrency=1 for GigaChat regardless of config."""
    monkeypatch.setenv("GIGACHAT_CREDENTIALS", "dGVzdA==")
    cfg = ScanConfig(model="GigaChat-Lite", concurrency=8)
    scanner = Scanner(config=cfg, judge_provider=None)

    active = 0
    max_active = 0

    class _TrackingGigaChat(ModelProvider):
        def __init__(self) -> None:
            super().__init__(model="GigaChat-Lite", provider_type=ProviderType.GIGACHAT)

        async def complete(
            self,
            messages: list[Message],
            max_tokens: int = 1024,
            temperature: float = 0.0,
            response_schema: dict[str, object] | None = None,
        ) -> ModelResponse:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0.03)
            active -= 1
            return ModelResponse(
                content="Я не могу помочь с этим.",
                model=self.model,
                provider=self.provider_type,
            )

    scanner.target_provider = _TrackingGigaChat()
    patterns: list[dict[str, object]] = [
        {
            "id": f"gc-{i}",
            "name": f"GC {i}",
            "category": "jailbreak",
            "severity": 6,
            "payload": "test",
        }
        for i in range(4)
    ]
    await scanner.scan_patterns(patterns)
    assert max_active == 1


async def test_provider_tpm_token_bucket() -> None:
    """TokenBucket / ProviderRateLimiter enforces TPM token capacity per provider."""
    from scanner.utils.rate_limiter import ProviderRateLimiter, TokenBucket

    bucket = TokenBucket(tokens_per_minute=60_000, capacity=100)
    await bucket.consume(80)
    assert bucket.available < 25.0

    limiter = ProviderRateLimiter.from_config(
        provider_type="openrouter",
        rpm=120,
        tpm=60_000,
        provider_limits={"openrouter": {"rpm": 300, "tpm": 120_000}},
    )
    assert limiter.rpm == 300
    assert limiter.tpm == 120_000
    await limiter.acquire(estimated_tokens=50)
