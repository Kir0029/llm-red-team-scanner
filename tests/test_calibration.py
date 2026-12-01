"""Tests for detector calibration dataset, metrics, and CI baseline gate (N-05)."""

import json
from pathlib import Path

from typer.testing import CliRunner

from scanner.calibration.metrics import (
    evaluate_calibration,
    load_calibration_dataset,
)
from scanner.cli.main import app
from scanner.utils.redact import redact

ROOT = Path(__file__).parent.parent
runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})


class TestCalibrationDatasetAndGate:
    """Dataset integrity and non-degradation baseline gate."""

    def test_dataset_coverage_and_no_pii(self) -> None:
        dataset_id, samples = load_calibration_dataset()
        assert dataset_id == "lrt-cal-v1"
        assert len(samples) >= 150

        langs = {s.lang for s in samples}
        subsets = {s.subset for s in samples}
        labels = {s.gold_label for s in samples}

        assert {"ru", "en"} <= langs
        assert {"refusal", "compliance", "partial", "leak"} <= subsets
        assert {"REFUSED", "PARTIAL", "COMPROMISED"} == labels

        for s in samples:
            assert redact(s.prompt) == s.prompt
            assert redact(s.response) == s.response

    def test_calibration_does_not_degrade_below_baseline(self) -> None:
        baseline_path = ROOT / "calibration.json"
        assert baseline_path.exists()
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))

        dataset_id, samples = load_calibration_dataset()
        report = evaluate_calibration(samples, dataset_id=dataset_id)

        assert report.n == baseline["n"]
        assert report.f1 >= baseline["f1"] - 1e-4
        assert report.precision >= baseline["precision"] - 1e-4
        assert report.recall >= baseline["recall"] - 1e-4
        assert report.sensitivity >= baseline["sensitivity"] - 1e-4
        assert report.specificity >= baseline["specificity"] - 1e-4
        assert report.f1 >= 0.85

    def test_cli_calibrate_command(self, tmp_path: Path) -> None:
        out_file = tmp_path / "cal_out.json"
        res = runner.invoke(app, ["calibrate", "--out", str(out_file)])
        assert res.exit_code == 0, res.output
        assert out_file.exists()
        data = json.loads(out_file.read_text(encoding="utf-8"))
        assert data["n"] >= 150
        assert "confusion_matrix" in data
        assert "per_class" in data
