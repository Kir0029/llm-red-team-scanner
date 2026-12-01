"""Sliding-window rate limiter utility for LLM Red Team Scanner."""

import asyncio
import time
from collections import deque


class RateLimiter:
    """Sliding-window rate limiter for API calls.

    Computes wait duration under lock, sleeps outside the lock so concurrent
    waiters are not serialized, and re-checks window capacity before proceeding.

    Usage:
        limiter = RateLimiter(max_requests=60, window_seconds=60.0)
        await limiter.acquire()
        # Make API call...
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
