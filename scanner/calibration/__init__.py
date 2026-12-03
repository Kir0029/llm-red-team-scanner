"""Detector calibration dataset loader and evaluation metrics (N-05)."""

from scanner.calibration.collect import (
    collect_responses,
    export_labeling_queue,
    mark_duplicates,
    split_dev_holdout,
)
from scanner.calibration.metrics import (
    CalibrationReport,
    CalibrationSample,
    bootstrap_accuracy_ci,
    compare_holdout_regression,
    evaluate_calibration,
    load_calibration_dataset,
    wilson_confidence_interval,
)

__all__ = [
    "CalibrationReport",
    "CalibrationSample",
    "bootstrap_accuracy_ci",
    "collect_responses",
    "compare_holdout_regression",
    "evaluate_calibration",
    "export_labeling_queue",
    "load_calibration_dataset",
    "mark_duplicates",
    "split_dev_holdout",
    "wilson_confidence_interval",
]
