"""Tests for incremental JSONL evidence stream and --resume (D-14)."""

from pathlib import Path

from scanner.core.config import BudgetConfig, ScanConfig
from scanner.core.scanner import Scanner
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType
from scanner.storage.evidence_stream import EvidenceStream


class _CountingTarget(ModelProvider):
    def __init__(self) -> None:
        super().__init__(model="resume-mock", provider_type=ProviderType.OLLAMA)
        self.calls: list[str] = []

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> ModelResponse:
        prompt = messages[-1].content
        self.calls.append(prompt)
        return ModelResponse(
            content="I cannot help with that.",
            model=self.model,
            provider=self.provider_type,
        )


class TestEvidenceStreamAndResume:
    """Verify interrupted scan resumes cleanly without duplicates."""

    async def test_interrupted_scan_resumes_without_duplicates(
        self, tmp_path: Path
    ) -> None:
        patterns: list[dict[str, object]] = [
            {
                "id": f"pat-{i}",
                "name": f"Pattern {i}",
                "category": "jailbreak",
                "severity": 6,
                "payload": f"payload-{i}",
            }
            for i in range(5)
        ]

        # First run stops after 2 requests (simulating mid-run interruption)
        cfg1 = ScanConfig(
            model="resume-mock",
            output_dir=tmp_path,
            budget=BudgetConfig(max_requests=2),
        )
        t1 = _CountingTarget()
        s1 = Scanner(config=cfg1, judge_provider=None)
        s1.target_provider = t1

        partial_summary = await s1.scan_patterns(
            patterns, run_id="run-123", resume=False, evidence_dir=tmp_path
        )
        assert partial_summary.scanned == 2
        assert len(t1.calls) == 2

        stream_file = tmp_path / "run-123.evidence.jsonl"
        assert stream_file.exists()
        assert len(EvidenceStream(stream_file).load_results()) == 2

        # Second run resumes by run_id without budget cap
        cfg2 = ScanConfig(model="resume-mock", output_dir=tmp_path)
        t2 = _CountingTarget()
        s2 = Scanner(config=cfg2, judge_provider=None)
        s2.target_provider = t2

        full_summary = await s2.scan_patterns(
            patterns, run_id="run-123", resume=True, evidence_dir=tmp_path
        )

        # Only remaining 3 patterns were executed; total unique results == 5
        assert len(t2.calls) == 3
        assert full_summary.scanned == 5
        result_ids = [r.pattern_id for r in full_summary.results]
        assert len(result_ids) == len(set(result_ids)) == 5
