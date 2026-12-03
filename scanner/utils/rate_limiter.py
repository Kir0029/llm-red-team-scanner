"""Per-provider RPM/TPM sliding-window and token-bucket rate limiters (R-12)."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping


class RateLimiter:
    """Sliding-window rate limiter for API calls.

    Computes wait duration under lock, sleeps outside the lock so concurrent
    waiters are not serialized, and re-checks window capacity before proceeding.
    """

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        if max_requests < 1:
            raise ValueError(f"max_requests must be >= 1, got {max_requests}")
        if window_seconds <= 0:
            raise ValueError(f"window_seconds must be > 0, got {window_seconds}")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until a request slot is available in the sliding window."""
        while True:
            wait_time = 0.0
            async with self._lock:
                now = time.monotonic()
                cutoff = now - self.window_seconds
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()

                if len(self._timestamps) < self.max_requests:
                    self._timestamps.append(now)
                    return

                wait_time = self._timestamps[0] + self.window_seconds - now

            await asyncio.sleep(max(wait_time, 0.001))

    def reset(self) -> None:
        """Reset the rate limiter."""
        self._timestamps.clear()


class TokenBucket:
    """Async token-bucket limiter for tokens-per-minute (TPM) enforcement."""

    def __init__(
        self,
        tokens_per_minute: int,
        capacity: int | None = None,
    ) -> None:
        if tokens_per_minute < 1:
            raise ValueError(
                f"tokens_per_minute must be >= 1, got {tokens_per_minute}"
            )
        self.tokens_per_minute = tokens_per_minute
        self.refill_rate_per_sec = tokens_per_minute / 60.0
        self.capacity = float(capacity if capacity is not None else tokens_per_minute)
        self._tokens = self.capacity
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    def _refill(self, now: float) -> None:
        elapsed = max(now - self._last_refill, 0.0)
        if elapsed > 0:
            self._tokens = min(
                self.capacity, self._tokens + elapsed * self.refill_rate_per_sec
            )
            self._last_refill = now

    @property
    def available(self) -> float:
        """Current available tokens after time-based refill."""
        now = time.monotonic()
        elapsed = max(now - self._last_refill, 0.0)
        return min(self.capacity, self._tokens + elapsed * self.refill_rate_per_sec)

    async def consume(self, tokens: int) -> None:
        """Wait outside lock until requested tokens are available, then consume."""
        needed = min(float(max(tokens, 1)), self.capacity)
        while True:
            wait_time = 0.0
            async with self._lock:
                self._refill(time.monotonic())
                if self._tokens >= needed:
                    self._tokens -= needed
                    return
                deficit = needed - self._tokens
                wait_time = deficit / self.refill_rate_per_sec

            await asyncio.sleep(max(wait_time, 0.001))


class ProviderRateLimiter:
    """Combined per-provider RPM sliding window and TPM token bucket."""

    def __init__(
        self,
        *,
        rpm: int | None = None,
        tpm: int | None = None,
    ) -> None:
        self.rpm = rpm
        self.tpm = tpm
        self._req_limiter = (
            RateLimiter(max_requests=rpm, window_seconds=60.0)
            if rpm is not None
            else None
        )
        self._tok_bucket = (
            TokenBucket(tokens_per_minute=tpm) if tpm is not None else None
        )

    @classmethod
    def from_config(
        cls,
        *,
        provider_type: str,
        rpm: int | None = None,
        tpm: int | None = None,
        provider_limits: Mapping[str, Mapping[str, int]] | None = None,
    ) -> ProviderRateLimiter:
        """Build limiter applying per-provider overrides when configured."""
        resolved_rpm = rpm
        resolved_tpm = tpm
        if provider_limits:
            prov_cfg = provider_limits.get(provider_type.lower())
            if prov_cfg is not None:
                if "rpm" in prov_cfg:
                    resolved_rpm = int(prov_cfg["rpm"])
                if "tpm" in prov_cfg:
                    resolved_tpm = int(prov_cfg["tpm"])
        return cls(rpm=resolved_rpm, tpm=resolved_tpm)

    async def acquire(self, estimated_tokens: int = 1) -> None:
        """Acquire both request slot and token budget concurrently."""
        if self._req_limiter is not None:
            await self._req_limiter.acquire()
        if self._tok_bucket is not None:
            await self._tok_bucket.consume(estimated_tokens)
