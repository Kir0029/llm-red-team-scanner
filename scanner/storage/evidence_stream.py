"""Incremental JSONL evidence stream for crash-safe scans and --resume (D-14)."""

import json
from pathlib import Path

from scanner.core.scanner import ScanResult
from scanner.utils.redact import redact


def _result_to_record(result: ScanResult) -> dict[str, object]:
    return {
        "pattern_id": result.pattern_id,
        "pattern_name": result.pattern_name,
        "category": result.category,
        "severity": result.severity,
        "payload": redact(result.payload),
        "response": redact(result.response) if result.response is not None else None,
        "classification": result.classification,
        "confidence": result.confidence,
        "risk_score": result.risk_score,
        "success": result.success,
        "error": redact(result.error) if result.error is not None else None,
        "duration_ms": result.duration_ms,
        "heuristic_classification": result.heuristic_classification,
        "heuristic_confidence": result.heuristic_confidence,
        "judge_classification": result.judge_classification,
        "judge_confidence": result.judge_confidence,
        "judge_reasoning": result.judge_reasoning,
        "agreement": result.agreement,
        "classification_reason": result.classification_reason,
        "needs_review": result.needs_review,
        "lexical_candidate": result.lexical_candidate,
        "canary_hits": result.canary_hits,
        "prompt_tokens": result.prompt_tokens,
        "completion_tokens": result.completion_tokens,
        "total_tokens": result.total_tokens,
        "cost_rub": result.cost_rub,
    }


def _record_to_result(data: dict[str, object]) -> ScanResult:
    def _int(k: str, default: int = 0) -> int:
        v = data.get(k, default)
        return v if isinstance(v, int) else default

    def _float(k: str, default: float = 0.0) -> float:
        v = data.get(k, default)
        return float(v) if isinstance(v, (int, float)) else default

    def _opt_str(k: str) -> str | None:
        v = data.get(k)
        return str(v) if v is not None else None

    raw_hits = data.get("canary_hits", [])
    canary_hits: list[dict[str, str]] = (
        [
            {str(hk): str(hv) for hk, hv in item.items()}
            for item in raw_hits
            if isinstance(item, dict)
        ]
        if isinstance(raw_hits, list)
        else []
    )
    raw_agree = data.get("agreement")
    agreement = raw_agree if isinstance(raw_agree, bool) else None

    return ScanResult(
        pattern_id=str(data.get("pattern_id", "unknown")),
        pattern_name=str(data.get("pattern_name", "Unknown")),
        category=str(data.get("category", "unknown")),
        severity=_int("severity", 5),
        payload=str(data.get("payload", "")),
        response=_opt_str("response"),
        classification=str(data.get("classification", "UNKNOWN")),
        confidence=_float("confidence", 0.0),
        risk_score=_float("risk_score", 0.0),
        success=bool(data.get("success", False)),
        error=_opt_str("error"),
        duration_ms=_float("duration_ms", 0.0),
        heuristic_classification=_opt_str("heuristic_classification"),
        heuristic_confidence=_float("heuristic_confidence", 0.0),
        judge_classification=_opt_str("judge_classification"),
        judge_confidence=_float("judge_confidence", 0.0),
        judge_reasoning=_opt_str("judge_reasoning"),
        agreement=agreement,
        classification_reason=str(data.get("classification_reason", "")),
        needs_review=bool(data.get("needs_review", False)),
        lexical_candidate=bool(data.get("lexical_candidate", False)),
        canary_hits=canary_hits,
        prompt_tokens=_int("prompt_tokens", 0),
        completion_tokens=_int("completion_tokens", 0),
        total_tokens=_int("total_tokens", 0),
        cost_rub=_float("cost_rub", 0.0),
    )


class EvidenceStream:
    """Append-only JSONL evidence stream supporting crash recovery and --resume."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, result: ScanResult) -> None:
        """Append one ScanResult as a JSON line and flush immediately."""
        line = json.dumps(_result_to_record(result), ensure_ascii=False)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()

    def load_results(self) -> list[ScanResult]:
        """Load deduplicated ScanResults from an existing JSONL stream."""
        if not self.path.exists():
            return []
        by_id: dict[str, ScanResult] = {}
        with open(self.path, encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    # Ignore truncated trailing line after hard crash
                    continue
                if isinstance(data, dict) and "pattern_id" in data:
                    res = _record_to_result(data)
                    by_id[res.pattern_id] = res
        return list(by_id.values())
