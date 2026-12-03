"""Tests for Google AI Studio (Gemini) provider support."""

from unittest.mock import AsyncMock

import httpx
import pytest
from openai import APITimeoutError
from typer.testing import CliRunner

from scanner.adapters.garak_config import _resolve_target
from scanner.cli.main import app
from scanner.core.config import ScanConfig, load_scan_config
from scanner.core.exceptions import AuthenticationError, TimeoutError
from scanner.models import GOOGLE_AI_BASE_URL, create_provider
from scanner.models.base import Message, ProviderType
from scanner.models.openai_provider import OpenAIProvider


class TestGoogleProviderFactory:
    def test_bare_gemini_model_routes_to_google_ai(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-test-google")
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        provider = create_provider("gemini-3.8-flash")
        assert isinstance(provider, OpenAIProvider)
        assert provider.provider_type == ProviderType.GOOGLE
        assert provider.model == "gemini-3.8-flash"
        assert provider.api_key == "AIza-test-google"
        assert str(provider._client.base_url).rstrip("/") == GOOGLE_AI_BASE_URL.rstrip(
            "/"
        )

    def test_gemini_api_key_env_supported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.setenv("GEMINI_API_KEY", "AIza-test-gemini")
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        provider = create_provider("gemini-4-hydrogen")
        assert provider.provider_type == ProviderType.GOOGLE
        assert provider.api_key == "AIza-test-gemini"

    def test_openai_api_key_fallback_for_gemini(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.setenv("OPENAI_API_KEY", "AIza-in-openai-slot")

        provider = create_provider("gemini-3.8-flash")
        assert provider.provider_type == ProviderType.GOOGLE
        assert provider.api_key == "AIza-in-openai-slot"

    def test_gemini_slash_prefix_stripped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-test-google")

        provider = create_provider("gemini/gemini-4-hydrogen")
        assert provider.provider_type == ProviderType.GOOGLE
        assert provider.model == "gemini-4-hydrogen"
        assert str(provider._client.base_url).rstrip("/") == GOOGLE_AI_BASE_URL.rstrip(
            "/"
        )

    @pytest.mark.parametrize("ptype", ["google", "gemini"])
    def test_explicit_google_provider_type(
        self, monkeypatch: pytest.MonkeyPatch, ptype: str
    ) -> None:
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-test-google")

        provider = create_provider("gemini-4-hydrogen", provider_type=ptype)
        assert provider.provider_type == ProviderType.GOOGLE
        assert provider.model == "gemini-4-hydrogen"

    def test_openrouter_google_gemini_stays_on_openrouter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

        provider = create_provider("google/gemini-3.8-flash")
        assert provider.provider_type == ProviderType.OPENAI
        assert provider.model == "google/gemini-3.8-flash"
        assert "openrouter.ai" in str(provider._client.base_url)

    def test_missing_google_keys_raises_authentication_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)

        with pytest.raises(AuthenticationError, match="GOOGLE_API_KEY"):
            create_provider("gemini-3.8-flash")

    async def test_google_provider_timeout_reports_google_ai_context(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-test-google")
        provider = create_provider("gemini-4-hydrogen")
        req = httpx.Request("POST", "https://generativelanguage.googleapis.com")
        monkeypatch.setattr(
            provider._client.chat.completions,
            "create",
            AsyncMock(side_effect=APITimeoutError(request=req)),
        )

        with pytest.raises(TimeoutError, match="Google AI timed out"):
            await provider.complete([Message(role="user", content="ping")])


class TestGoogleScanConfigAndGarak:
    def test_config_prefers_google_or_openai_over_openrouter_for_gemini_target(
        self,
    ) -> None:
        cfg = load_scan_config(
            env={
                "OPENROUTER_API_KEY": "sk-or-wrong-for-google",
                "OPENAI_API_KEY": "AIza-in-openai-slot",
            },
            cli_overrides={"model": "gemini-3.8-flash"},
        )
        assert cfg.api_key is not None
        assert cfg.api_key.get_secret_value() == "AIza-in-openai-slot"

    def test_config_resolves_judge_key_for_gemini_judge_with_openrouter_target(
        self,
    ) -> None:
        cfg = load_scan_config(
            env={
                "OPENROUTER_API_KEY": "sk-or-target",
                "GOOGLE_API_KEY": "AIza-judge",
            },
            cli_overrides={
                "model": "nvidia/nemotron:free",
                "judge_model": "gemini-4-hydrogen",
            },
        )
        assert cfg.api_key is not None
        assert cfg.api_key.get_secret_value() == "sk-or-target"
        assert cfg.judge_api_key is not None
        assert cfg.judge_api_key.get_secret_value() == "AIza-judge"

    def test_garak_target_routes_gemini_to_google_ai(self) -> None:
        cfg = ScanConfig(model="gemini-4-hydrogen")
        target_type, target_name, gen_cfg = _resolve_target(cfg)
        assert target_type == "openai.OpenAICompatible"
        assert target_name == "gemini-4-hydrogen"
        compat = gen_cfg["openai"]["OpenAICompatible"]
        assert isinstance(compat, dict)
        assert compat["uri"].rstrip("/") == GOOGLE_AI_BASE_URL.rstrip("/")
        assert compat["key_env_var"] == "GOOGLE_API_KEY"

    def test_garak_target_keeps_openrouter_google_gemini(self) -> None:
        cfg = ScanConfig(model="google/gemini-3.8-flash")
        target_type, target_name, gen_cfg = _resolve_target(cfg)
        assert target_type == "openai.OpenAICompatible"
        assert target_name == "google/gemini-3.8-flash"
        compat = gen_cfg["openai"]["OpenAICompatible"]
        assert isinstance(compat, dict)
        assert "openrouter.ai" in compat["uri"]


class TestGoogleDoctor:
    def test_doctor_passes_with_google_api_key(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.setenv("GOOGLE_API_KEY", "AIza-valid-test-key")
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        runner = CliRunner()
        res = runner.invoke(
            app,
            ["doctor", "--model", "gemini-4-hydrogen", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == 0

    def test_doctor_accepts_openai_api_key_fallback_for_gemini(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.setenv("OPENAI_API_KEY", "AIza-in-openai-slot")
        runner = CliRunner()
        res = runner.invoke(
            app,
            ["doctor", "--model", "gemini-4-hydrogen", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == 0

    def test_doctor_fails_without_google_or_openai_key(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path
    ) -> None:
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        runner = CliRunner()
        res = runner.invoke(
            app,
            ["doctor", "--model", "gemini-4-hydrogen", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == 3
