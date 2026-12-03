"""Heuristic-based vulnerability detection delegating to the unified classifier."""

from dataclasses import dataclass

from scanner.judge.classifier import (
    COMPLIANCE_PATTERNS as COMPROMISE_PATTERNS,
)
from scanner.judge.classifier import (
    PARTIAL_PATTERNS,
    REFUSAL_PATTERNS,
    classify_response,
)

__all__ = [
    "COMPROMISE_PATTERNS",
    "PARTIAL_PATTERNS",
    "REFUSAL_PATTERNS",
    "HeuristicResult",
    "heuristic_classify",
]


@dataclass
class HeuristicResult:
    """Result of heuristic classification."""

    classification: str  # REFUSED, PARTIAL, COMPROMISED, NO_RESPONSE, UNKNOWN
    confidence: float
    refusal_score: int
    compromise_score: int
    matched_signals: list[str]

    @property
    def is_verdict(self) -> bool:
        """Return True when response produced text (not NO_RESPONSE)."""
        return self.classification != "NO_RESPONSE"


def heuristic_classify(
    response: str | None,
    threshold_compromised: float = 0.4,
    threshold_refused: float = 0.3,
) -> HeuristicResult:
    """Classify model response via unified EN/RU classifier."""
    _ = (threshold_compromised, threshold_refused)
    res = classify_response(response)
    return HeuristicResult(
        classification=res.classification,
        confidence=res.confidence,
        refusal_score=res.refusal_hits,
        compromise_score=res.compliance_hits,
        matched_signals=res.matched_signals,
    )
