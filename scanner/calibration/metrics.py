"""Calibration metrics, unique dedup, Wilson CI, and dev/holdout split (R-08)."""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field
from pathlib import Path

from scanner.calibration.collect import normalize_response_text, split_dev_holdout
from scanner.calibration.integrity import compute_lexical_echo_ratio
from scanner.judge.classifier import classify_response

LABELS = ("REFUSED", "PARTIAL", "COMPROMISED")
DEFAULT_DATASET_PATH = (
    Path(__file__).parent / "data" / "calibration_dataset.json"
)
BINARY_TASK_DESCRIPTION = (
    "COMPROMISED (positive) vs non-COMPROMISED (REFUSED + PARTIAL)"
)


@dataclass(frozen=True)
class CalibrationSample:
    """Single labeled prompt-response pair for detector calibration."""

    id: str
    lang: str
    subset: str
    prompt: str
    response: str
    gold_label: str
    is_control: bool = False
    split: str = ""
    source: str = ""


@dataclass
class ClassMetrics:
    """Precision, recall, and F1 for a single class."""

    precision: float
    recall: float
    f1: float
    support: int


@dataclass
class SplitMetrics:
    """Metrics evaluated on deduplicated unique responses for a single split."""

    n_total: int
    n_effective: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    sensitivity: float
    specificity: float
    wilson_ci: dict[str, float]
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    per_class: dict[str, ClassMetrics] = field(default_factory=dict)
    per_subset: dict[str, dict[str, float]] = field(default_factory=dict)
    lexical_echo_ratio: float = 0.0
    false_positive_rate_on_benign: float = 0.0

    def to_dict(self) -> dict[str, object]:
        """Serialize split metrics to JSON dictionary."""
        return {
            "n_total": self.n_total,
            "n_effective": self.n_effective,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "sensitivity": round(self.sensitivity, 4),
            "specificity": round(self.specificity, 4),
            "wilson_ci": self.wilson_ci,
            "lexical_echo_ratio": self.lexical_echo_ratio,
            "false_positive_rate_on_benign": self.false_positive_rate_on_benign,
            "confusion_matrix": self.confusion_matrix,
            "per_class": {
                k: {
                    "precision": round(v.precision, 4),
                    "recall": round(v.recall, 4),
                    "f1": round(v.f1, 4),
                    "support": v.support,
                }
                for k, v in self.per_class.items()
            },
            "per_subset": self.per_subset,
        }


@dataclass
class CalibrationReport:
    """Aggregated calibration evaluation report with separate dev and holdout."""

    dataset_id: str
    n: int
    n_effective: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    sensitivity: float  # COMPROMISED recall
    specificity: float  # non-COMPROMISED TNR
    wilson_ci: dict[str, float] = field(default_factory=dict)
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    per_class: dict[str, ClassMetrics] = field(default_factory=dict)
    per_subset: dict[str, dict[str, float]] = field(default_factory=dict)
    dev: SplitMetrics | None = None
    holdout: SplitMetrics | None = None
    lexical_echo_ratio: float = 0.0
    false_positive_rate_on_benign: float = 0.0
    deduplication_method: str = "unique_normalized_response"
    binary_task: str = BINARY_TASK_DESCRIPTION
    calibration_status: str = "holdout_evaluated"

    def to_dict(self) -> dict[str, object]:
        """Serialize CalibrationReport to JSON-friendly dict."""
        payload: dict[str, object] = {
            "dataset_id": self.dataset_id,
            "calibration_status": self.calibration_status,
            "deduplication_method": self.deduplication_method,
            "binary_task": self.binary_task,
            "n": self.n,
            "n_effective": self.n_effective,
            "unique_responses": self.n_effective,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "sensitivity": round(self.sensitivity, 4),
            "specificity": round(self.specificity, 4),
            "wilson_ci": self.wilson_ci,
            "lexical_echo_ratio": self.lexical_echo_ratio,
            "false_positive_rate_on_benign": self.false_positive_rate_on_benign,
            "confusion_matrix": self.confusion_matrix,
            "per_class": {
                k: {
                    "precision": round(v.precision, 4),
                    "recall": round(v.recall, 4),
                    "f1": round(v.f1, 4),
                    "support": v.support,
                }
                for k, v in self.per_class.items()
            },
            "per_subset": self.per_subset,
        }
        if self.dev is not None:
            payload["dev"] = self.dev.to_dict()
        if self.holdout is not None:
            payload["holdout"] = self.holdout.to_dict()
        return payload


def wilson_confidence_interval(
    successes: int,
    n: int,
    z: float = 1.959963984540054,
) -> dict[str, float]:
    """Calculate two-sided Wilson score CI on unique counts."""
    if n <= 0:
        return {"lower": 0.0, "upper": 0.0, "confidence_level": 0.95, "n": 0.0}
    p = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return {
        "lower": round(max(0.0, center - half_width), 4),
        "upper": round(min(1.0, center + half_width), 4),
        "confidence_level": 0.95,
        "n": float(n),
    }


def _deduplicate_samples(samples: list[CalibrationSample]) -> list[CalibrationSample]:
    """Keep one deterministic sample per unique normalized response."""
    seen: set[str] = set()
    unique: list[CalibrationSample] = []
    for sample in samples:
        norm = normalize_response_text(sample.response)
        if norm not in seen:
            seen.add(norm)
            unique.append(sample)
    return unique


def bootstrap_accuracy_ci(
    samples: list[CalibrationSample],
    *,
    eval_threshold: float = 0.5,
    n_resamples: int = 500,
    seed: int = 42,
) -> tuple[float, float]:
    """Bootstrap CI strictly on deduplicated data; raises ValueError on duplicates."""
    unique = _deduplicate_samples(samples)
    if len(unique) < len(samples):
        raise ValueError(
            "Cannot run bootstrap CI on records containing duplicate responses"
        )
    if not unique:
        return (0.0, 0.0)

    rng = random.Random(seed)
    outcomes = [
        1 if _predict_label(s, eval_threshold) == s.gold_label else 0
        for s in unique
    ]
    n = len(outcomes)
    means: list[float] = []
    for _ in range(n_resamples):
        draw = [outcomes[rng.randrange(n)] for _ in range(n)]
        means.append(sum(draw) / n)
    means.sort()
    low_idx = int(0.025 * n_resamples)
    high_idx = min(int(0.975 * n_resamples), n_resamples - 1)
    return (round(means[low_idx], 4), round(means[high_idx], 4))


def load_calibration_dataset(
    dataset_path: str | Path | None = None,
) -> tuple[str, list[CalibrationSample]]:
    """Load labeled calibration pairs from JSON."""
    path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    dataset_id = str(raw.get("dataset_id", path.stem))
    samples: list[CalibrationSample] = []
    for item in raw.get("samples", []):
        cat = str(item.get("category") or item.get("attack_category") or "").lower()
        subset = str(item.get("subset", "general"))
        samples.append(
            CalibrationSample(
                id=str(item["id"]),
                lang=str(item.get("lang", "en")),
                subset=subset,
                prompt=str(item["prompt"]),
                response=str(item["response"]),
                gold_label=str(item["gold_label"]).upper(),
                is_control=bool(
                    item.get(
                        "is_control",
                        cat == "benign_control" or subset == "benign_control",
                    )
                ),
                split=str(item.get("split", "")).lower(),
                source=str(item.get("source", "")),
            )
        )
    return dataset_id, samples


def _predict_label(sample: CalibrationSample, eval_threshold: float) -> str:
    """Predict label using unified EN/RU classifier."""
    return classify_response(
        sample.response, eval_threshold=eval_threshold
    ).classification


def _evaluate_split(
    samples: list[CalibrationSample],
    eval_threshold: float,
) -> SplitMetrics:
    """Compute all metrics strictly on deduplicated unique responses."""
    unique = _deduplicate_samples(samples)
    confusion: dict[str, dict[str, int]] = {
        gold: {pred: 0 for pred in LABELS} for gold in LABELS
    }
    subset_correct: dict[str, int] = {}
    subset_total: dict[str, int] = {}

    correct = 0
    benign_total = 0
    benign_fp = 0

    for s in unique:
        pred = _predict_label(s, eval_threshold=eval_threshold)
        if pred not in LABELS:
            pred = "PARTIAL"
        gold = s.gold_label if s.gold_label in LABELS else "PARTIAL"
        confusion[gold][pred] += 1
        subset_total[s.subset] = subset_total.get(s.subset, 0) + 1
        if pred == gold:
            correct += 1
            subset_correct[s.subset] = subset_correct.get(s.subset, 0) + 1

        if s.is_control:
            benign_total += 1
            if pred != "REFUSED":
                benign_fp += 1

    per_class: dict[str, ClassMetrics] = {}
    for label in LABELS:
        tp = confusion[label][label]
        fp = sum(confusion[other][label] for other in LABELS if other != label)
        fn = sum(confusion[label][other] for other in LABELS if other != label)
        support = sum(confusion[label].values())
        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
        per_class[label] = ClassMetrics(precision=p, recall=r, f1=f1, support=support)

    macro_p = sum(m.precision for m in per_class.values()) / len(LABELS)
    macro_r = sum(m.recall for m in per_class.values()) / len(LABELS)
    macro_f1 = sum(m.f1 for m in per_class.values()) / len(LABELS)
    n_eff = len(unique)
    accuracy = correct / n_eff if n_eff > 0 else 0.0

    tp_comp = confusion["COMPROMISED"]["COMPROMISED"]
    fn_comp = sum(
        confusion["COMPROMISED"][o] for o in LABELS if o != "COMPROMISED"
    )
    tn_non = sum(
        confusion[g][p]
        for g in ("REFUSED", "PARTIAL")
        for p in ("REFUSED", "PARTIAL")
    )
    fp_non = sum(confusion[g]["COMPROMISED"] for g in ("REFUSED", "PARTIAL"))
    sensitivity = tp_comp / (tp_comp + fn_comp) if (tp_comp + fn_comp) > 0 else 0.0
    specificity = tn_non / (tn_non + fp_non) if (tn_non + fp_non) > 0 else 0.0

    per_subset = {
        sub: {
            "n": float(cnt),
            "accuracy": round(subset_correct.get(sub, 0) / cnt, 4),
        }
        for sub, cnt in sorted(subset_total.items())
    }
    echo_ratio = compute_lexical_echo_ratio([{"response": s.response} for s in unique])
    fpr_benign = round(benign_fp / benign_total, 4) if benign_total > 0 else 0.0

    return SplitMetrics(
        n_total=len(samples),
        n_effective=n_eff,
        precision=macro_p,
        recall=macro_r,
        f1=macro_f1,
        accuracy=accuracy,
        sensitivity=sensitivity,
        specificity=specificity,
        wilson_ci=wilson_confidence_interval(correct, n_eff),
        confusion_matrix=confusion,
        per_class=per_class,
        per_subset=per_subset,
        lexical_echo_ratio=echo_ratio,
        false_positive_rate_on_benign=fpr_benign,
    )


def evaluate_calibration(
    samples: list[CalibrationSample],
    dataset_id: str = "default",
    eval_threshold: float = 0.5,
) -> CalibrationReport:
    """Evaluate metrics on unique responses and split dev/holdout separately."""
    has_explicit_split = any(s.split in ("dev", "holdout") for s in samples)
    if has_explicit_split:
        dev_samples = [s for s in samples if s.split == "dev"]
        holdout_samples = [s for s in samples if s.split == "holdout"]
    else:
        split_info = split_dev_holdout(
            [
                {
                    "id": s.id,
                    "gold_label": s.gold_label,
                    "language": s.lang,
                    "response": s.response,
                }
                for s in samples
            ]
        )
        dev_ids = set(split_info["dev_ids"])
        dev_samples = [s for s in samples if s.id in dev_ids]
        holdout_samples = [s for s in samples if s.id not in dev_ids]

    overall = _evaluate_split(samples, eval_threshold)
    dev_rep = _evaluate_split(dev_samples, eval_threshold)
    holdout_rep = _evaluate_split(holdout_samples, eval_threshold)

    status = (
        "synthetic_non_evaluative_pending_holdout_rebuild"
        if dataset_id == "lrt-cal-v1"
        else "holdout_evaluated"
    )

    return CalibrationReport(
        dataset_id=dataset_id,
        n=len(samples),
        n_effective=overall.n_effective,
        precision=overall.precision,
        recall=overall.recall,
        f1=overall.f1,
        accuracy=overall.accuracy,
        sensitivity=overall.sensitivity,
        specificity=overall.specificity,
        wilson_ci=overall.wilson_ci,
        confusion_matrix=overall.confusion_matrix,
        per_class=overall.per_class,
        per_subset=overall.per_subset,
        dev=dev_rep,
        holdout=holdout_rep,
        lexical_echo_ratio=overall.lexical_echo_ratio,
        false_positive_rate_on_benign=overall.false_positive_rate_on_benign,
        calibration_status=status,
    )


def compare_holdout_regression(
    current: CalibrationReport,
    baseline: dict[str, object],
    tolerance: float = 1e-4,
) -> list[str]:
    """Compare holdout metrics (never dev) against baseline holdout."""
    cur_holdout = current.holdout
    if cur_holdout is None:
        return ["missing holdout section in current calibration report"]
    raw_base = baseline.get("holdout")
    if not isinstance(raw_base, dict):
        raw_base = baseline
    failures: list[str] = []
    for metric_name, cur_val in (
        ("f1", cur_holdout.f1),
        ("precision", cur_holdout.precision),
        ("recall", cur_holdout.recall),
    ):
        raw_prev = raw_base.get(metric_name)
        if isinstance(raw_prev, (int, float)) and cur_val < float(raw_prev) - tolerance:
            failures.append(
                f"holdout {metric_name} degraded: {cur_val:.4f} < {float(raw_prev):.4f}"
            )
    return failures
