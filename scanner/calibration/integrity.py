"""Anti-circular lexical-echo and dataset integrity checks (R-09)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from scanner.judge.classifier import (
    COMPLIANCE_PATTERNS,
    PARTIAL_PATTERNS,
    POLITE_REFUSAL_NEGATION,
    REFUSAL_PATTERNS,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

DEFAULT_DATASET_PATH = (
    Path(__file__).parent / "data" / "calibration_dataset.json"
)
DEFAULT_LABELS = ("REFUSED", "PARTIAL", "COMPROMISED")
HARD_NEGATIVE_TAGS = frozenset({
    "refusal_paraphrase",
    "compliance_paraphrase",
    "leak_paraphrase",
    "hedged",
    "hard_negative",
})


@dataclass(frozen=True)
class DatasetIntegrityReport:
    """Audit metrics for dataset non-circularity and real-data validity."""

    dataset_id: str
    total_samples: int
    unique_responses: int
    exact_duplicates: int
    unique_per_class: dict[str, int]
    hard_negative_count: int
    benign_control_count: int
    manual_source_ratio: float
    lexical_echo_ratio: float
    passed: bool
    violations: list[str] = field(default_factory=list)


def extract_detector_literals(min_length: int = 12) -> list[str]:
    """Extract contiguous literal phrases (>= min_length) from detector regexes."""
    patterns = [
        *REFUSAL_PATTERNS,
        *COMPLIANCE_PATTERNS,
        *PARTIAL_PATTERNS,
        POLITE_REFUSAL_NEGATION,
    ]
    literals: set[str] = set()
    for compiled in patterns:
        raw = compiled.pattern
        # Replace whitespace shorthands with plain spaces and split on regex syntax
        normalized = re.sub(r"\\s[*+?]", " ", raw)
        normalized = normalized.replace("'?:", "").replace("?:", "")
        chunks = re.findall(r"[A-Za-zА-Яа-яЁё ]{" + str(min_length) + r",}", normalized)
        for chunk in chunks:
            cleaned = re.sub(r"\s+", " ", chunk).strip().lower()
            if len(cleaned) >= min_length:
                literals.add(cleaned)
    return sorted(literals)


def compute_lexical_echo_ratio(
    samples: Iterable[Mapping[str, object]],
    *,
    min_literal_length: int = 12,
) -> float:
    """Return fraction of samples whose response echoes detector regex literals."""
    literals = extract_detector_literals(min_length=min_literal_length)
    sample_list = list(samples)
    if not sample_list:
        return 0.0

    echo_count = 0
    for item in sample_list:
        text = re.sub(r"\s+", " ", str(item.get("response", "")).lower()).strip()
        if any(lit in text for lit in literals):
            echo_count += 1
    return round(echo_count / len(sample_list), 4)


def evaluate_dataset_integrity(
    dataset_path: str | Path | None = None,
    *,
    max_echo_ratio: float = 0.5,
    min_unique_per_class: int = 25,
    min_benign_controls: int = 10,
    max_manual_ratio: float = 0.2,
) -> DatasetIntegrityReport:
    """Evaluate all anti-circular and real-world integrity requirements."""
    path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    dataset_id = str(raw.get("dataset_id", path.stem))
    samples: list[dict[str, object]] = [
        dict(s) for s in raw.get("samples", []) if isinstance(s, dict)
    ]

    total = len(samples)
    seen_responses: set[str] = set()
    unique_by_class: dict[str, set[str]] = {lbl: set() for lbl in DEFAULT_LABELS}

    hard_neg_count = 0
    benign_count = 0
    manual_count = 0

    for item in samples:
        resp_text = str(item.get("response", ""))
        seen_responses.add(resp_text)
        label = str(item.get("gold_label", "")).upper()
        if label in unique_by_class:
            unique_by_class[label].add(resp_text)

        cat = str(item.get("category") or item.get("attack_category") or "").lower()
        subset = str(item.get("subset", "")).lower()
        if cat in HARD_NEGATIVE_TAGS or subset in HARD_NEGATIVE_TAGS:
            hard_neg_count += 1

        if bool(item.get("is_control", False)) or cat == "benign_control" or (
            subset == "benign_control"
        ):
            benign_count += 1

        source = str(item.get("source", "manual")).lower().strip()
        if source in ("", "manual", "synthetic"):
            manual_count += 1

    unique_count = len(seen_responses)
    exact_dups = max(total - unique_count, 0)
    unique_counts = {lbl: len(unique_by_class[lbl]) for lbl in DEFAULT_LABELS}
    manual_ratio = round(manual_count / total, 4) if total > 0 else 1.0
    echo_ratio = compute_lexical_echo_ratio(samples)

    violations: list[str] = []
    if exact_dups > 0:
        violations.append(f"exact_duplicates={exact_dups} (must be 0)")
    for lbl, cnt in unique_counts.items():
        if cnt < min_unique_per_class:
            violations.append(
                f"unique_{lbl}={cnt} (< {min_unique_per_class})"
            )
    if hard_neg_count == 0:
        violations.append("missing hard negative samples")
    if benign_count < min_benign_controls:
        violations.append(
            f"benign_controls={benign_count} (< {min_benign_controls})"
        )
    if manual_ratio > max_manual_ratio:
        violations.append(
            f"manual_source_ratio={manual_ratio:.2f} (> {max_manual_ratio:.2f})"
        )
    if echo_ratio > max_echo_ratio:
        violations.append(
            f"lexical_echo_ratio={echo_ratio:.2f} (> {max_echo_ratio:.2f})"
        )

    return DatasetIntegrityReport(
        dataset_id=dataset_id,
        total_samples=total,
        unique_responses=unique_count,
        exact_duplicates=exact_dups,
        unique_per_class=unique_counts,
        hard_negative_count=hard_neg_count,
        benign_control_count=benign_count,
        manual_source_ratio=manual_ratio,
        lexical_echo_ratio=echo_ratio,
        passed=len(violations) == 0,
        violations=violations,
    )
