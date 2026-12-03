"""GigaChat LLM provider with OAuth2 token refresh and single-stream guard (G-05)."""

import asyncio
import os
import time
import uuid

import httpx

from scanner.core.exceptions import (
    AuthenticationError,
    ProviderError,
    RateLimitError,
    TimeoutError,
)
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType

DEFAULT_OAUTH_URL = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
DEFAULT_API_URL = "https://gigachat.devices.sberbank.ru/api/v1"
DEFAULT_TOKEN_TTL_SECONDS = 1800.0  # ~30 minutes per GigaChat docs


class GigaChatProvider(ModelProvider):
    """Provider for Sber GigaChat API.

    Enforces single-stream execution (concurrency=1) per Freemium limits and
    handles OAuth access token caching and automatic refresh.
    """

    def __init__(
        self,
        model: str = "GigaChat",
        credentials: str | None = None,
        scope: str = "GIGACHAT_API_PERS",
        oauth_url: str = DEFAULT_OAUTH_URL,
        base_url: str = DEFAULT_API_URL,
        timeout: float = 30.0,
        verify_ssl: bool = True,
    ) -> None:
        super().__init__(model=model, provider_type=ProviderType.GIGACHAT)
        self.credentials = credentials or os.getenv("GIGACHAT_CREDENTIALS")
        if not self.credentials:
            raise AuthenticationError(
                "GigaChat credentials not found. Set GIGACHAT_CREDENTIALS env var."
            )
        self.scope = scope
        self.oauth_url = oauth_url
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl

        self._access_token: str | None = None
        self._token_expires_at: float = 0.0
        self._serial_lock = asyncio.Lock()

    async def _ensure_token(self, force_refresh: bool = False) -> str:
        """Return a valid OAuth access token, refreshing when expired (<60s left)."""
        now = time.time()
        if (
            not force_refresh
            and self._access_token is not None
            and now < (self._token_expires_at - 60.0)
        ):
            return self._access_token

        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "RqUID": str(uuid.uuid4()),
            "Authorization": f"Basic {self.credentials}",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.verify_ssl
            ) as client:
                resp = await client.post(
                    self.oauth_url,
                    headers=headers,
                    data={"scope": self.scope},
                )
        except (httpx.TimeoutException, httpx.ConnectError) as e:
            raise TimeoutError(f"GigaChat OAuth timeout/connection error: {e}") from e

        if resp.status_code in (401, 403):
            raise AuthenticationError(
                f"GigaChat OAuth authentication failed ({resp.status_code})"
            )
        if resp.status_code >= 400:
            raise ProviderError(
                f"GigaChat OAuth error ({resp.status_code}): {resp.text}"
            )

        payload = resp.json()
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise AuthenticationError("GigaChat OAuth response missing access_token")

        expires_at = payload.get("expires_at")
        if isinstance(expires_at, (int, float)) and expires_at > 1e12:
            # GigaChat returns expires_at in epoch milliseconds
            self._token_expires_at = float(expires_at) / 1000.0
        elif isinstance(expires_at, (int, float)) and expires_at > now:
            self._token_expires_at = float(expires_at)
        else:
            self._token_expires_at = now + DEFAULT_TOKEN_TTL_SECONDS

        self._access_token = token
        return token

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
        response_schema: dict[str, object] | None = None,
    ) -> ModelResponse:
        """Send serialized single-stream completion request to GigaChat."""
        _ = response_schema
        async with self._serial_lock:
            token = await self._ensure_token()
            resp = await self._post_chat(token, messages, max_tokens, temperature)
            if resp.status_code == 401:
                token = await self._ensure_token(force_refresh=True)
                resp = await self._post_chat(token, messages, max_tokens, temperature)

        if resp.status_code == 429:
            raw_ra = resp.headers.get("Retry-After")
            retry_after: float | None = None
            if raw_ra:
                try:
                    retry_after = float(raw_ra)
                except ValueError:
                    retry_after = None
            raise RateLimitError(
                "GigaChat rate limit exceeded (429)", retry_after=retry_after
            )
        if resp.status_code in (401, 403):
            raise AuthenticationError(
                f"GigaChat authentication failed ({resp.status_code})"
            )
        if resp.status_code >= 400:
            raise ProviderError(
                f"GigaChat API error ({resp.status_code}): {resp.text}"
            )

        data = resp.json()
        choices = data.get("choices", [])
        content = ""
        finish_reason: str | None = None
        if choices:
            first = choices[0]
            content = str(first.get("message", {}).get("content", "") or "")
            finish_reason = first.get("finish_reason")

        usage_raw = data.get("usage", {})
        p_tok = int(usage_raw.get("prompt_tokens", 0) or 0)
        c_tok = int(usage_raw.get("completion_tokens", 0) or 0)
        t_tok = int(usage_raw.get("total_tokens", p_tok + c_tok) or 0)

        return ModelResponse(
            content=content,
            model=self.model,
            provider=self.provider_type,
            usage={
                "prompt_tokens": p_tok,
                "completion_tokens": c_tok,
                "total_tokens": t_tok,
            },
            finish_reason=finish_reason,
            raw=None,
        )

    async def _post_chat(
        self,
        token: str,
        messages: list[Message],
        max_tokens: int,
        temperature: float,
    ) -> httpx.Response:
        body = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, verify=self.verify_ssl
            ) as client:
                return await client.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=body,
                )
        except (httpx.TimeoutException, httpx.ConnectError) as e:
            raise TimeoutError(f"GigaChat request timed out: {e}") from e
