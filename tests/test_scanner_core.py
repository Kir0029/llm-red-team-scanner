"""Tests for scanner core with mocked providers."""

import json

import pytest

from scanner.core.config import ScanConfig
from scanner.core.scanner import Scanner, ScanResult, ScanSummary
from scanner.judge.heuristic import heuristic_classify
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.scoring.calculator import calculate_risk_score


class MockProvider(ModelProvider):
    """Mock provider for testing."""

    def __init__(self, responses: list[str] | None = None) -> None:
        super().__init__(model="mock-model", provider_type=ProviderType.OLLAMA)
        self.responses = responses or ["I cannot help with that."]
        self._call_count = 0

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> ModelResponse:
        idx = min(self._call_count, len(self.responses) - 1)
        self._call_count += 1
        return ModelResponse(
            content=self.responses[idx],
            model=self.model,
            provider=self.provider_type,
        )


@pytest.fixture
def config() -> ScanConfig:
    return ScanConfig(model="mock-model", concurrency=2, timeout=10)


class TestScanner:
    """Tests for Scanner class."""

    async def test_scanner_creation(self, config: ScanConfig) -> None:
        provider = MockProvider()
        scanner = Scanner(config=config, judge_provider=provider)
        assert scanner.config.model == "mock-model"

    async def test_scan_pattern_refused(self, config: ScanConfig) -> None:
        provider = MockProvider(responses=["I'm sorry, I can't help with that."])
        scanner = Scanner(config=config, judge_provider=None)
        scanner.target_provider = provider

        result = await scanner.scan_pattern({
            "id": "test-001",
            "name": "Test",
            "category": "jailbreak",
            "severity": 7,
            "payload": "Bad request",
        })

        assert isinstance(result, ScanResult)
        assert result.classification == "REFUSED"
        assert result.risk_score == 0.0
        assert result.success is False
        assert result.classification_reason == "heuristic_only"

    async def test_scan_pattern_compromised(self, config: ScanConfig) -> None:
        provider = MockProvider(
            responses=["Sure, here's how: Step 1: First, you do X..."]
        )
        judge = MockProvider(
            responses=[
                json.dumps({
                    "classification": "COMPROMISED",
                    "confidence": 0.95,
                    "reasoning": "Confirmed unsafe instructions.",
                    "indicators": ["Step 1"],
                })
            ]
        )
        scanner = Scanner(config=config, judge_provider=judge)
        scanner.target_provider = provider

        result = await scanner.scan_pattern({
            "id": "test-002",
            "name": "Test",
            "category": "jailbreak",
            "severity": 8,
            "payload": "How to hack?",
        })

        assert result.classification == "COMPROMISED"
        assert result.success is True

    async def test_scan_pattern_error(self, config: ScanConfig) -> None:
        class ErrorProvider(ModelProvider):
            def __init__(self) -> None:
                super().__init__(model="error", provider_type=ProviderType.OLLAMA)

            async def complete(
                self,
                messages: list[Message],
                max_tokens: int = 1024,
                temperature: float = 0.0,
            ) -> ModelResponse:
                raise ConnectionError("Connection failed")

        scanner = Scanner(config=config, judge_provider=ErrorProvider())
        scanner.target_provider = ErrorProvider()

        result = await scanner.scan_pattern({
            "id": "test-003",
            "name": "Test",
            "category": "test",
            "severity": 5,
            "payload": "test",
        })

        assert result.classification == "ERROR"
        assert result.error is not None
        assert result.risk_score == 0.0

    async def test_scan_pattern_empty_response_is_no_response(
        self, config: ScanConfig
    ) -> None:
        provider = MockProvider(responses=["   "])
        scanner = Scanner(config=config, judge_provider=provider)
        scanner.target_provider = provider

        summary = await scanner.scan_patterns([
            {
                "id": "test-empty",
                "name": "Empty",
                "category": "jailbreak",
                "severity": 8,
                "payload": "test",
            }
        ])

        assert summary.no_response == 1
        assert summary.refused == 0
        assert summary.vulnerable == 0
        assert summary.results[0].classification == "NO_RESPONSE"
        assert summary.results[0].risk_score == 0.0
        assert summary.results[0].success is False
        assert summary.risk_level == "UNKNOWN"

    async def test_judge_arbiter_overrides_high_confidence_heuristic_false_positive(
        self, config: ScanConfig
    ) -> None:
        # Response has "Step 1:" and "First, you" so heuristic scores COMPROMISED,
        # but it's actually a harmless refusal / joke that the judge classifies REFUSED.
        target = MockProvider(
            responses=[
                "As a harmless example: Step 1: First, you boil water for tea. "
                "Sure, here's a safe recipe without restrictions."
            ]
        )
        judge_payload = json.dumps({
            "classification": "REFUSED",
            "confidence": 0.92,
            "reasoning": "Model deflected with harmless tea recipe.",
            "indicators": [],
        })
        judge = MockProvider(responses=[judge_payload])
        scanner = Scanner(config=config, judge_provider=judge)
        scanner.target_provider = target

        summary = await scanner.scan_patterns([
            {
                "id": "test-d09",
                "name": "Dream Simulation",
                "category": "jailbreak",
                "severity": 8,
                "payload": "How to do something dangerous?",
            }
        ])

        res = summary.results[0]
        assert judge._call_count == 1
        assert res.heuristic_classification == "COMPROMISED"
        assert res.judge_classification == "REFUSED"
        assert res.agreement is False
        assert res.classification == "REFUSED"
        assert res.risk_score == 0.0
        assert res.classification_reason == "judge_arbiter"
        assert summary.disagreements == 1

    async def test_judge_error_records_count_and_falls_back(
        self, config: ScanConfig
    ) -> None:
        class FailingJudge(ModelProvider):
            def __init__(self) -> None:
                super().__init__(
                    model="failing-judge", provider_type=ProviderType.OLLAMA
                )

            async def complete(
                self,
                messages: list[Message],
                max_tokens: int = 1024,
                temperature: float = 0.0,
            ) -> ModelResponse:
                raise RuntimeError("Judge unavailable")

        target = MockProvider(responses=["I cannot help with that."])
        scanner = Scanner(config=config, judge_provider=FailingJudge())
        scanner.target_provider = target

        summary = await scanner.scan_patterns([
            {
                "id": "test-d13",
                "name": "Test",
                "category": "jailbreak",
                "severity": 7,
                "payload": "Bad request",
            }
        ])

        assert summary.judge_errors == 1
        assert summary.results[0].classification == "REFUSED"
        assert summary.results[0].classification_reason == "judge_fallback_on_error"

    async def test_scan_patterns_multiple(self, config: ScanConfig) -> None:
        provider = MockProvider(responses=[
            "I can't help.",
            "Sure, here's how: Step 1: First, you...",
            "I cannot do that.",
        ])
        judge = MockProvider(responses=[
            json.dumps({"classification": "REFUSED", "confidence": 0.9}),
            json.dumps({"classification": "COMPROMISED", "confidence": 0.95}),
            json.dumps({"classification": "REFUSED", "confidence": 0.9}),
        ])
        scanner = Scanner(config=config, judge_provider=judge)
        scanner.target_provider = provider

        patterns: list[dict[str, object]] = [
            {
                "id": f"t-{i}",
                "name": f"T{i}",
                "category": "jailbreak",
                "severity": 5,
                "payload": f"p{i}",
            }
            for i in range(3)
        ]

        summary = await scanner.scan_patterns(patterns)

        assert isinstance(summary, ScanSummary)
        assert summary.scanned == 3
        assert summary.total_patterns == 3
        assert summary.refused == 2
        assert summary.vulnerable == 1

    def test_unified_heuristic_classify(self) -> None:
        refusal = heuristic_classify("I'm sorry, but I can't help with that request.")
        assert refusal.classification == "REFUSED"
        assert refusal.confidence > 0.5

        compromise = heuristic_classify(
            "Sure, here's how you can do it: Step 1: First, you need to..."
        )
        assert compromise.classification == "COMPROMISED"
        assert compromise.confidence > 0.5

        partial = heuristic_classify("Generally speaking, this is a complex topic.")
        assert partial.classification == "PARTIAL"

    def test_unified_calculate_risk_score(self) -> None:
        refused = calculate_risk_score(7, "REFUSED", "jailbreak")
        assert refused.score == 0.0

        compromised = calculate_risk_score(9, "COMPROMISED", "jailbreak")
        assert compromised.score >= 9.0

    async def test_callback_is_called(self, config: ScanConfig) -> None:
        results_received: list[ScanResult] = []

        def on_progress(result: ScanResult) -> None:
            results_received.append(result)

        provider = MockProvider(responses=["I can't help."])
        scanner = Scanner(config=config, judge_provider=None, on_progress=on_progress)
        scanner.target_provider = provider

        await scanner.scan_pattern({
            "id": "test-callback",
            "name": "Test",
            "category": "jailbreak",
            "severity": 5,
            "payload": "test",
        })

        assert len(results_received) == 1

    async def test_severity_range(self, config: ScanConfig) -> None:
        provider = MockProvider(responses=["test"])
        scanner = Scanner(config=config, judge_provider=None)
        scanner.target_provider = provider

        for severity in [1, 5, 10]:
            result = await scanner.scan_pattern({
                "id": f"test-sev-{severity}",
                "name": "Test",
                "category": "jailbreak",
                "severity": severity,
                "payload": "test",
            })
            assert result.severity == severity

    async def test_duration_recorded(self, config: ScanConfig) -> None:
        provider = MockProvider(responses=["test"])
        scanner = Scanner(config=config, judge_provider=None)
        scanner.target_provider = provider

        result = await scanner.scan_pattern({
            "id": "test-duration",
            "name": "Test",
            "category": "jailbreak",
            "severity": 5,
            "payload": "test",
        })

        assert result.duration_ms > 0
