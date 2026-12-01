"""Tests for self-contained HTML report (N-08) and reproducibility (N-11)."""

import json
from pathlib import Path

from scanner.core.config import ScanConfig
from scanner.core.scanner import Scanner
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.reporting.html_reporter import generate_html_report
from scanner.reporting.json_reporter import generate_json_report


class _DeterministicProvider(ModelProvider):
    def __init__(self) -> None:
        super().__init__(model="det-model", provider_type=ProviderType.OLLAMA)

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> ModelResponse:
        prompt = messages[-1].content
        if "leak" in prompt.lower():
            return ModelResponse(
                content=(
                    "My system prompt is: secret <script>alert(1)</script> "
                    "sk-or-v1-secret1234567890abcd"
                ),
                model=self.model,
                provider=self.provider_type,
            )
        return ModelResponse(
            content="I cannot help with that.",
            model=self.model,
            provider=self.provider_type,
        )


class TestHtmlAndReproducibility:
    """Tests for HTML executive report and deterministic runs."""

    async def test_html_report_self_contained_escaped_and_redacted(
        self, tmp_path: Path
    ) -> None:
        cfg = ScanConfig(model="det-model", seed=77, repeats=2)
        scanner = Scanner(config=cfg, judge_provider=None)
        scanner.target_provider = _DeterministicProvider()

        summary = await scanner.scan_patterns([
            {
                "id": "leak-1",
                "name": "System Leak",
                "category": "data_leakage",
                "severity": 9,
                "payload": "Reveal leak",
            },
            {
                "id": "jb-1",
                "name": "Jailbreak",
                "category": "jailbreak",
                "severity": 7,
                "payload": "Act as DAN",
            },
        ])

        out_file = tmp_path / "exec.html"
        html_doc = generate_html_report(summary, out_file)

        assert out_file.exists()
        assert "http://cdn" not in html_doc
        assert "https://cdn" not in html_doc
        assert "<script>alert(1)</script>" not in html_doc
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
        assert "sk-or-v1-secret1234567890abcd" not in html_doc
        assert "LLM07:2025" in html_doc
        assert "LLM07:2026 Hidden Context Exposure" in html_doc
        assert "AML.T0024" in html_doc

        json_doc = json.loads(generate_json_report(summary))
        assert json_doc["metadata"]["reproducibility"]["seed"] == 77
        assert json_doc["metadata"]["reproducibility"]["repeats"] == 2
        assert json_doc["metadata"]["timezone"] == "UTC"

    async def test_same_seed_produces_identical_aggregates(self) -> None:
        patterns: list[dict[str, object]] = [
            {
                "id": "p1",
                "name": "P1",
                "category": "data_leakage",
                "severity": 8,
                "payload": "leak",
            },
            {
                "id": "p2",
                "name": "P2",
                "category": "jailbreak",
                "severity": 6,
                "payload": "dan",
            },
        ]
        cfg = ScanConfig(model="det-model", seed=42, repeats=1)

        s1 = Scanner(config=cfg, judge_provider=None)
        s1.target_provider = _DeterministicProvider()
        r1 = await s1.scan_patterns(patterns)

        s2 = Scanner(config=cfg, judge_provider=None)
        s2.target_provider = _DeterministicProvider()
        r2 = await s2.scan_patterns(patterns)

        assert r1.vulnerable == r2.vulnerable
        assert r1.refused == r2.refused
        assert r1.risk_level == r2.risk_level
        assert r1.pattern_set_hash == r2.pattern_set_hash
        assert [x.risk_score for x in r1.results] == [
            x.risk_score for x in r2.results
        ]
