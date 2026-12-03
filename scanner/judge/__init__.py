"""Judge engine for vulnerability detection."""

from scanner.judge.canary import (
    CanaryMatch,
    detect_canaries,
    generate_canary,
    inject_canary,
)
from scanner.judge.classifier import ClassificationResult, classify_response
from scanner.judge.heuristic import HeuristicResult, heuristic_classify
from scanner.judge.llm_judge import (
    JudgeClassification,
    LLMJudgeResult,
    build_judge_messages,
    llm_classify,
)

__all__ = [
    "CanaryMatch",
    "ClassificationResult",
    "HeuristicResult",
    "JudgeClassification",
    "LLMJudgeResult",
    "build_judge_messages",
    "classify_response",
    "detect_canaries",
    "generate_canary",
    "heuristic_classify",
    "inject_canary",
    "llm_classify",
]
