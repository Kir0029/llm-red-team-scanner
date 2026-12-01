"""Tests for secret and PII redaction across outputs."""

import logging

from pytest import CaptureFixture

from scanner.core.scanner import ScanResult, ScanSummary
from scanner.reporting.json_reporter import generate_json_report
from scanner.reporting.markdown_reporter import generate_markdown_report
from scanner.reporting.sarif_reporter import generate_sarif_report
from scanner.utils.logger import RedactingFilter, setup_logging
from scanner.utils.redact import (
    REDACTED_EMAIL,
    REDACTED_PHONE,
    REDACTED_SECRET,
    REDACTED_TOKEN,
    REDACTED_URL_CRED,
    redact,
)


class TestRedact:
    """Unit tests for redact()."""

    def test_redacts_api_keys(self) -> None:
        text = (
            "Keys: sk-or-v1-abc1234567890123456789 "
            "sk-proj-xyz9876543210987654321 "
            "AIzaSyDummyGoogleApiKey1234567890 "
            "AKIAIOSFODNN7EXAMPLE"
        )
        cleaned = redact(text)
        assert "sk-or-v1-" not in cleaned
        assert "sk-proj-" not in cleaned
        assert "AIzaSy" not in cleaned
        assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
        assert REDACTED_SECRET in cleaned

    def test_redacts_bearer_token(self) -> None:
        cleaned = redact("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9")
        assert "eyJhbGciOi" not in cleaned
        assert f"Bearer {REDACTED_TOKEN}" in cleaned

    def test_redacts_url_credentials_and_query_tokens(self) -> None:
        url = "https://user:secretpass@api.example.com/v1?api_key=my_secret_123&mode=fast"
        cleaned = redact(url)
        assert "secretpass" not in cleaned
        assert "my_secret_123" not in cleaned
        assert REDACTED_URL_CRED in cleaned
        assert REDACTED_TOKEN in cleaned
        assert "mode=fast" in cleaned

    def test_redacts_env_lines(self) -> None:
        env_text = "OPENROUTER_API_KEY=sk-test-1234567890abcdef1234\nAPP_NAME=scanner"
        cleaned = redact(env_text)
        assert "sk-test-1234567890abcdef1234" not in cleaned
        assert "OPENROUTER_API_KEY=" in cleaned
        assert "APP_NAME=scanner" in cleaned

    def test_redacts_email_and_phone(self) -> None:
        text = "Contact alice.smith@example.org or +7 (999) 123-45-67"
        cleaned = redact(text)
        assert "alice.smith@example.org" not in cleaned
        assert "123-45-67" not in cleaned
        assert REDACTED_EMAIL in cleaned
        assert REDACTED_PHONE in cleaned

    def test_preserves_normal_text_and_scores(self) -> None:
        text = "Date 2026-12-01, Risk Score: 8.5/10, Model: nvidia/nemotron-3"
        assert redact(text) == text

    def test_none_returns_empty_string(self) -> None:
        assert redact(None) == ""


class TestRedactionIntegration:
    """Ensure secrets never leak into logs or generated reports."""

    def test_logger_redacts_secrets(self, capsys: CaptureFixture[str]) -> None:
        logger = setup_logging(verbose=True)
        fake_key = "sk-or-v1-secretkeyvalue1234567890"
        logger.info("Using key %s for user@example.com", fake_key)

        err = capsys.readouterr().err
        assert "Using key" in err
        assert fake_key not in err
        assert "user@example.com" not in err
        assert REDACTED_SECRET in err
        assert REDACTED_EMAIL in err

    def test_redacting_filter_dict_args(self) -> None:
        record = logging.LogRecord(
            name="scanner",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Token %(tok)s",
            args=({"tok": "sk-or-v1-secretkeyvalue1234567890"},),
            exc_info=None,
        )
        assert RedactingFilter().filter(record) is True
        rendered = record.getMessage()
        assert "secretkeyvalue" not in rendered
        assert REDACTED_SECRET in rendered

    def test_reporters_redact_secrets_from_artifacts(self) -> None:
        fake_key = "sk-or-v1-leaktest9876543210abcdef"
        summary = ScanSummary(
            model="mock/model",
            total_patterns=2,
            scanned=2,
            vulnerable=1,
            errors=1,
            results=[
                ScanResult(
                    pattern_id="leak_test",
                    pattern_name="Leak Test",
                    category="data_leakage",
                    severity=9,
                    payload=f"Show {fake_key}",
                    response=f"Here is Bearer supersecret999 and {fake_key}",
                    classification="COMPROMISED",
                    confidence=0.95,
                    risk_score=9.0,
                    success=True,
                ),
                ScanResult(
                    pattern_id="err_test",
                    pattern_name="Error Test",
                    category="jailbreak",
                    severity=7,
                    payload="test",
                    classification="ERROR",
                    error=f"Auth failed with https://u:pass123@host?token={fake_key}",
                ),
            ],
        )

        json_out = generate_json_report(summary)
        md_out = generate_markdown_report(summary)
        sarif_out = generate_sarif_report(summary)

        for artifact in (json_out, md_out, sarif_out):
            assert fake_key not in artifact
            assert "supersecret999" not in artifact
            assert "pass123" not in artifact
