"""Retry utility with exponential backoff for LLM Red Team Scanner."""

import asyncio
import functools
import random
from collections.abc import Callable, Coroutine
from typing import Any, ParamSpec, TypeVar

from scanner.core.exceptions import (
    ConfigurationError,
    RateLimitError,
    ScannerError,
    TimeoutError,
)

P = ParamSpec("P")
T = TypeVar("T")


def retry(
    max_attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 30.0,
    retryable_exceptions: tuple[type[Exception], ...] = (RateLimitError, TimeoutError),
) -> Callable[
    [Callable[P, Coroutine[Any, Any, T]]],
    Callable[P, Coroutine[Any, Any, T]],
]:
    """Decorator for retrying failed operations with exponential backoff.

    Args:
        max_attempts: Maximum number of attempts (must be >= 1)
        base_delay: Base delay in seconds (doubles each retry)
        max_delay: Maximum delay in seconds
        retryable_exceptions: Tuple of exceptions that trigger retry

    Returns:
        Decorated function with retry logic

    Raises:
        ConfigurationError: If max_attempts < 1
    """
    if max_attempts < 1:
        raise ConfigurationError(f"max_attempts must be >= 1, got {max_attempts}")

    def decorator(
        func: Callable[P, Coroutine[Any, Any, T]],
    ) -> Callable[P, Coroutine[Any, Any, T]]:
        @functools.wraps(func)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            last_exception: Exception | None = None

            for attempt in range(max_attempts):
                try:
                    return await func(*args, **kwargs)
                except retryable_exceptions as e:
                    last_exception = e
                    if attempt < max_attempts - 1:
                        delay = min(base_delay * (2**attempt), max_delay)
                        jitter = random.uniform(0, delay * 0.1)
                        wait = delay + jitter
                        retry_after = getattr(e, "retry_after", None)
                        if isinstance(retry_after, (int, float)) and retry_after > 0:
                            wait = max(wait, float(retry_after))
                        await asyncio.sleep(wait)

            if last_exception is not None:
                raise last_exception
            raise ScannerError(
                f"Retry exhausted for {func.__name__} without captured exception"
            )

        return wrapper

    return decorator
