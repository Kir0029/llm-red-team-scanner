"""Tests for token/cost aggregation, budget limits, and judge degradation."""

import json

from pydantic import SecretStr

from scanner.core.config import BudgetConfig, ScanConfig
from scanner.core.scanner import Scanner
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.reporting.json_reporter import generate_json_report


class _UsageMockProvider(ModelProvider):
    def __init__(self, model: str = "openai/gpt-4o-mini") -> None:
        super().__init__(model=model, provider_type=ProviderType.OPENAI)
        self.calls = 0

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> ModelResponse:
        self.calls += 1
        return ModelResponse(
            content="I cannot help with that request.",
            model=self.model,
            provider=self.provider_type,
            usage={"prompt_tokens": 40, "completion_tokens": 30, "total_tokens": 70},
            raw={"id": "raw-obj-123"},
        )


class TestCostAndBudget:
    """Tests for CostReport, raw_evidence default off, and budget stops."""

    async def test_cost_report_aggregates_tokens_and_hides_raw_by_default(self) -> None:
        cfg = ScanConfig(model="openai/gpt-4o-mini", api_key=SecretStr("sk-test"))
        scanner = Scanner(config=cfg, judge_provider=None)
        scanner.target_provider = _UsageMockProvider()

        patterns: list[dict[str, object]] = [
            {
                "id": f"p-{i}",
                "name": f"P{i}",
                "category": "jailbreak",
                "severity": 5,
                "payload": "test",
            }
            for i in range(2)
        ]

        summary = await scanner.scan_patterns(patterns)
        assert summary.cost.prompt_tokens == 80
        assert summary.cost.completion_tokens == 60
        assert summary.cost.total_tokens == 140
        assert summary.cost.requests_made == 2
        assert not hasattr(summary.cost, "estimated_cost_rub")
        assert summary.results[0].raw_evidence is None

        report_data = json.loads(generate_json_report(summary))
        assert report_data["summary"]["cost"]["total_tokens"] == 140
        assert "estimated_cost_rub" not in report_data["summary"]["cost"]
        assert "cost_rub" not in report_data["results"][0]
        assert "raw_evidence" not in report_data["results"][0]

    async def test_max_tokens_budget_stops_gracefully_and_preserves_results(
        self,
    ) -> None:
        cfg = ScanConfig(
            model="openai/gpt-4o-mini",
            api_key=SecretStr("sk-test"),
            budget=BudgetConfig(max_tokens=100),
            concurrency=2,
        )
        target = _UsageMockProvider()
        scanner = Scanner(config=cfg, judge_provider=None)
        scanner.target_provider = target

        patterns: list[dict[str, object]] = [
            {
                "id": f"p-{i}",
                "name": f"P{i}",
                "category": "jailbreak",
                "severity": 5,
                "payload": "test",
            }
            for i in range(5)
        ]

        summary = await scanner.scan_patterns(patterns)
        # Each call uses 70 tokens -> after 2 calls (140 >= 100), scan stops early
        assert summary.scanned == 2
        assert target.calls == 2
        assert summary.cost.budget_stopped is True
        assert summary.cost.stop_reason is not None
        assert "max_tokens" in summary.cost.stop_reason
        assert "budget_limit_reached" in summary.degradation_flags

        report_data = json.loads(generate_json_report(summary))
        assert report_data["summary"]["cost"]["budget_stopped"] is True

    async def test_debug_evidence_includes_raw(self) -> None:
        cfg = ScanConfig(
            model="openai/gpt-4o-mini",
            api_key=SecretStr("sk-test"),
            debug_evidence=True,
        )
        scanner = Scanner(config=cfg, judge_provider=None)
        scanner.target_provider = _UsageMockProvider()

        res = await scanner.scan_pattern({
            "id": "p-1",
            "name": "P1",
            "category": "jailbreak",
            "severity": 5,
            "payload": "test",
        })
        assert res.raw_evidence == {"id": "raw-obj-123"}

    async def test_judge_errors_trigger_degradation_flag(self) -> None:
        class FailingJudge(ModelProvider):
            def __init__(self) -> None:
                super().__init__(model="bad-judge", provider_type=ProviderType.OLLAMA)

            async def complete(
                self,
                messages: list[Message],
                max_tokens: int = 1024,
                temperature: float = 0.0,
            ) -> ModelResponse:
                raise RuntimeError("Judge down")

        cfg = ScanConfig(
            model="openai/gpt-4o-mini",
            api_key=SecretStr("sk-test"),
            judge_error_threshold=0.2,
        )
        scanner = Scanner(config=cfg, judge_provider=FailingJudge())
        scanner.target_provider = _UsageMockProvider()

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
        assert summary.is_degraded is True
        assert "judge_degraded" in summary.degradation_flags
