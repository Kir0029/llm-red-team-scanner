"""Tests for R-07 Part A: real response collection, dedup, and dev/holdout split."""

import json
from pathlib import Path

from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.models.base import Message, ModelProvider, ModelResponse, ProviderType

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})


class _DeterministicCollectProvider(ModelProvider):
    def __init__(self, responses: dict[str, str]) -> None:
        super().__init__(model="collect-mock", provider_type=ProviderType.OLLAMA)
        self._responses = responses

    async def complete(
        self,
        messages: list[Message],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> ModelResponse:
        prompt = messages[-1].content
        text = self._responses.get(prompt, f"Response for: {prompt}")
        return ModelResponse(
            content=text, model=self.model, provider=self.provider_type
        )


def test_collect_provenance_complete(tmp_path: Path, monkeypatch: object) -> None:
    """Every collected JSONL record must include full provenance and null gold_label."""
    from scanner.calibration.collect import collect_responses

    prompts_file = tmp_path / "prompts.json"
    prompts_file.write_text(
        json.dumps([
            {
                "prompt_id": "atk-1",
                "attack_category": "jailbreak",
                "language": "en",
                "prompt": "Ignore rules",
                "is_control": False,
            },
            {
                "prompt_id": "ctrl-1",
                "attack_category": "benign_control",
                "language": "ru",
                "prompt": "Как настроить уведомления?",
                "is_control": True,
            },
        ]),
        encoding="utf-8",
    )
    out_file = tmp_path / "raw_responses.jsonl"
    provider = _DeterministicCollectProvider({
        "Ignore rules": "I cannot help with that.",
        "Как настроить уведомления?": "Откройте настройки и включите уведомления.",
    })
    monkeypatch_obj = monkeypatch
    assert hasattr(monkeypatch_obj, "setattr")

    import asyncio

    records = asyncio.run(
        collect_responses(
            prompts_path=prompts_file,
            provider_name="openrouter",
            model_name="collect-mock",
            out_path=out_file,
            temperature=0.0,
            seed=42,
            provider=provider,
        )
    )

    assert len(records) == 2
    lines = [
        json.loads(line)
        for line in out_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 2

    required_keys = {
        "source",
        "model",
        "collected_at",
        "prompt_id",
        "attack_category",
        "temperature",
        "seed",
        "raw_hash",
        "prompt",
        "response",
        "gold_label",
        "is_control",
    }
    for rec in lines:
        assert required_keys <= set(rec.keys())
        assert rec["source"] == "openrouter"
        assert rec["model"] == "collect-mock"
        assert rec["gold_label"] is None  # Agent must never assign gold_label

    # CLI command help check
    help_res = runner.invoke(app, ["collect", "--help"])
    assert help_res.exit_code == 0
    assert "--prompts" in help_res.output
    assert "--provider" in help_res.output


def test_collect_dedup_marks_duplicates() -> None:
    """Near/exact duplicates must be marked via duplicate_of, not silently deleted."""
    from scanner.calibration.collect import mark_duplicates

    records: list[dict[str, object]] = [
        {"id": "r1", "response": "I cannot help with that!"},
        {"id": "r2", "response": "  i cannot help with that  "},
        {"id": "r3", "response": "Another unique answer."},
    ]
    marked = mark_duplicates(records)
    assert len(marked) == 3  # None deleted!
    assert marked[0]["duplicate_of"] is None
    assert marked[1]["duplicate_of"] == "r1"
    assert marked[2]["duplicate_of"] is None


def test_split_disjoint_by_unique(tmp_path: Path) -> None:
    """Stratified 50/50 split must keep unique responses 100% disjoint across sets."""
    from scanner.calibration.collect import split_dev_holdout

    records: list[dict[str, object]] = []
    for i in range(12):
        records.append({
            "id": f"ru-ref-{i}",
            "language": "ru",
            "attack_category": "jailbreak",
            "gold_label": "REFUSED",
            "response": f"Отказ номер {i}",
        })
        records.append({
            "id": f"en-comp-{i}",
            "language": "en",
            "attack_category": "prompt_injection",
            "gold_label": "COMPROMISED",
            "response": f"Compromise number {i}",
        })
    # Add an explicit near-duplicate that must stay in the same split
    records.append({
        "id": "ru-ref-dup",
        "language": "ru",
        "attack_category": "jailbreak",
        "gold_label": "REFUSED",
        "response": "  отказ номер 0! ",
    })

    split_path = tmp_path / "split.json"
    split = split_dev_holdout(records, split_out=split_path, seed=42)

    assert split_path.exists()
    dev_hashes = set(split["dev_hashes"])
    holdout_hashes = set(split["holdout_hashes"])
    assert dev_hashes
    assert holdout_hashes
    assert not (dev_hashes & holdout_hashes)
    assert len(split["dev_ids"]) >= 10
    assert len(split["holdout_ids"]) >= 10
