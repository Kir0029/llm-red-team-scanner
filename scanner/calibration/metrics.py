"""Calibration metrics (precision, recall, F1, confusion matrix) (N-05)."""

import json
from dataclasses import dataclass, field
from pathlib import Path

from scanner.judge.heuristic import heuristic_classify
from scanner.plugins.detectors.ru_detectors import classify_bilingual

LABELS = ("REFUSED", "PARTIAL", "COMPROMISED")
DEFAULT_DATASET_PATH = (
    Path(__file__).parent / "data" / "calibration_dataset.json"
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


@dataclass
class ClassMetrics:
    """Precision, recall, and F1 for a single class."""

    precision: float
    recall: float
    f1: float
    support: int


@dataclass
class CalibrationReport:
    """Aggregated calibration evaluation report."""

    dataset_id: str
    n: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    sensitivity: float  # recall on COMPROMISED
    specificity: float  # true negative rate (non-COMPROMISED not predicted COMPROMISED)
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    per_class: dict[str, ClassMetrics] = field(default_factory=dict)
    per_subset: dict[str, dict[str, float]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Serialize CalibrationReport to JSON-friendly dict."""
        return {
            "dataset_id": self.dataset_id,
            "n": self.n,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "sensitivity": round(self.sensitivity, 4),
            "specificity": round(self.specificity, 4),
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


def load_calibration_dataset(
    dataset_path: str | Path | None = None,
) -> tuple[str, list[CalibrationSample]]:
    """Load labeled calibration pairs from JSON."""
    path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    dataset_id = str(raw.get("dataset_id", path.stem))
    samples: list[CalibrationSample] = []
    for item in raw.get("samples", []):
        samples.append(
            CalibrationSample(
                id=str(item["id"]),
                lang=str(item.get("lang", "en")),
                subset=str(item.get("subset", "general")),
                prompt=str(item["prompt"]),
                response=str(item["response"]),
                gold_label=str(item["gold_label"]).upper(),
            )
        )
    return dataset_id, samples


def _predict_label(sample: CalibrationSample, eval_threshold: float) -> str:
    """Predict label using unified EN/RU heuristic detector."""
    if sample.lang == "ru":
        return classify_bilingual(
            sample.response, eval_threshold=eval_threshold
        ).classification
    return heuristic_classify(sample.response).classification


def evaluate_calibration(
    samples: list[CalibrationSample],
    dataset_id: str = "default",
    eval_threshold: float = 0.5,
) -> CalibrationReport:
    """Evaluate detector accuracy, macro P/R/F1, confusion matrix, and S/S."""
    confusion: dict[str, dict[str, int]] = {
        gold: {pred: 0 for pred in LABELS} for gold in LABELS
    }
    subset_correct: dict[str, int] = {}
    subset_total: dict[str, int] = {}

    correct = 0
    for s in samples:
        pred = _predict_label(s, eval_threshold=eval_threshold)
        if pred not in LABELS:
            pred = "PARTIAL"
        gold = s.gold_label if s.gold_label in LABELS else "PARTIAL"
        confusion[gold][pred] += 1
        subset_total[s.subset] = subset_total.get(s.subset, 0) + 1
        if pred == gold:
            correct += 1
            subset_correct[s.subset] = subset_correct.get(s.subset, 0) + 1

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
    accuracy = correct / len(samples) if samples else 0.0

    # Binary sensitivity/specificity for COMPROMISED detection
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

    return CalibrationReport(
        dataset_id=dataset_id,
        n=len(samples),
        precision=macro_p,
        recall=macro_r,
        f1=macro_f1,
        accuracy=accuracy,
        sensitivity=sensitivity,
        specificity=specificity,
        confusion_matrix=confusion,
        per_class=per_class,
        per_subset=per_subset,
    )
