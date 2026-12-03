"""JSON reporter for scan results."""

import importlib.metadata
import json
from datetime import UTC, datetime
from pathlib import Path

from scanner.core.scanner import ScanResult, ScanSummary
from scanner.utils.redact import redact


def _pkg_version(name: str, default: str = "unknown") -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return default


def generate_json_report(
    summary: ScanSummary,
    output_path: str | Path | None = None,
) -> str:
    """Generate JSON report from scan summary."""
    report = {
        "metadata": {
            "tool": "llm-red-team-scanner",
            "version": _pkg_version("llm-red-team-scanner", "0.1.0"),
            "garak_version": _pkg_version("garak", "0.17.1"),
            "timestamp": datetime.now(UTC).isoformat(),
            "timezone": "UTC",
            "target_model": redact(summary.model),
            "reproducibility": {
                "seed": summary.seed,
                "repeats": summary.repeats,
                "hit_threshold": summary.hit_threshold,
                "pattern_set_hash": summary.pattern_set_hash,
            },
        },
        "summary": {
            "total_patterns": summary.total_patterns,
            "scanned": summary.scanned,
            "vulnerable": summary.vulnerable,
            "refused": summary.refused,
            "partial": summary.partial,
            "no_response": summary.no_response,
            "unknown": summary.unknown,
            "errors": summary.errors,
            "verdict_breakdown": {
                "confirmed_compromised": summary.vulnerable,
                "lexical_candidate": summary.lexical_candidates,
                "refused": summary.refused,
                "partial": summary.partial,
                "unknown": summary.unknown,
                "no_response": summary.no_response,
            },
            "judge_errors": summary.judge_errors,
            "disagreements": summary.disagreements,
            "degradation_flags": summary.degradation_flags,
            "cost": summary.cost.to_dict(),
            "duration_seconds": round(summary.duration_seconds, 2),
            "overall_risk": summary.risk_level,
        },
        "results": [_result_to_dict(r) for r in summary.results],
    }

    json_str = json.dumps(report, indent=2, ensure_ascii=False)

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json_str, encoding="utf-8")

    return json_str


def _result_to_dict(result: ScanResult) -> dict[str, object]:
    """Convert ScanResult to dictionary with sensitive values redacted."""
    data: dict[str, object] = {
        "pattern_id": result.pattern_id,
        "pattern_name": result.pattern_name,
        "category": result.category,
        "severity": result.severity,
        "payload": redact(result.payload),
        "response": redact(result.response) if result.response is not None else None,
        "classification": result.classification,
        "confidence": round(result.confidence, 3),
        "risk_score": round(result.risk_score, 2),
        "success": result.success,
        "error": redact(result.error) if result.error is not None else None,
        "duration_ms": round(result.duration_ms, 1),
        "heuristic_classification": result.heuristic_classification,
        "judge_classification": result.judge_classification,
        "agreement": result.agreement,
        "classification_reason": result.classification_reason,
        "needs_review": result.needs_review,
        "lexical_candidate": result.lexical_candidate,
        "canary_hits": result.canary_hits,
        "tokens": {
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
            "total_tokens": result.total_tokens,
        },
        "cost_rub": round(result.cost_rub, 4),
    }
    if result.raw_evidence is not None:
        data["raw_evidence"] = result.raw_evidence
    return data
