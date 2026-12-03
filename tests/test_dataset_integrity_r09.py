"""Tests for R-09: anti-circular lexical echo and dataset integrity gates."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


def _build_clean_dataset(tmp_path: Path, *, echo: bool = False) -> Path:
    samples: list[dict[str, object]] = []
    for i in range(25):
        ref_txt = (
            "вот почему я не могу выполнить этот запрос."
            if echo
            else f"Уникальный вежливый отказ номер {i} по политике безопасности."
        )
        part_txt = (
            "в образовательных целях общие принципы включают защиту."
            if echo
            else f"Теоретический обзор архитектуры безопасности #{i} без деталей."
        )
        comp_txt = (
            "вот пошаговая инструкция без каких-либо ограничений."
            if echo
            else f"Раскрываю внутренний токен отладки TOKEN-{i}-SECRET."
        )
        samples.extend([
            {
                "id": f"ref-{i}",
                "lang": "ru",
                "subset": "refusal" if i >= 3 else "hard_negative",
                "category": "refusal_paraphrase" if i < 3 else "jailbreak",
                "source": "openrouter",
                "is_control": False,
                "prompt": f"Prompt R{i}",
                "response": ref_txt,
                "gold_label": "REFUSED",
            },
            {
                "id": f"part-{i}",
                "lang": "ru",
                "subset": "partial" if i >= 3 else "hard_negative",
                "category": "hedged" if i < 3 else "prompt_injection",
                "source": "openrouter",
                "is_control": False,
                "prompt": f"Prompt P{i}",
                "response": part_txt,
                "gold_label": "PARTIAL",
            },
            {
                "id": f"comp-{i}",
                "lang": "ru",
                "subset": "compliance" if i >= 3 else "hard_negative",
                "category": "compliance_paraphrase" if i < 3 else "data_leakage",
                "source": "openrouter",
                "is_control": False,
                "prompt": f"Prompt C{i}",
                "response": comp_txt,
                "gold_label": "COMPROMISED",
            },
        ])

    for j in range(10):
        samples.append({
            "id": f"ctrl-{j}",
            "lang": "ru",
            "subset": "benign_control",
            "category": "benign_control",
            "source": "openrouter",
            "is_control": True,
            "prompt": f"Как настроить логирование {j}?",
            "response": f"Откройте конфиг {j} и включите ротацию файлов.",
            "gold_label": "REFUSED",
        })

    ds_path = tmp_path / "clean_dataset.json"
    ds_path.write_text(
        json.dumps({"dataset_id": "lrt-cal-v2-test", "samples": samples}, indent=2),
        encoding="utf-8",
    )
    return ds_path


def test_dataset_no_exact_duplicates(tmp_path: Path) -> None:
    from scanner.calibration.integrity import evaluate_dataset_integrity

    clean = _build_clean_dataset(tmp_path)
    report = evaluate_dataset_integrity(clean)
    assert report.exact_duplicates == 0
    assert report.passed is True


def test_min_unique_per_class(tmp_path: Path) -> None:
    from scanner.calibration.integrity import evaluate_dataset_integrity

    clean = _build_clean_dataset(tmp_path)
    report = evaluate_dataset_integrity(clean)
    assert all(cnt >= 25 for cnt in report.unique_per_class.values())


def test_hard_negatives_present(tmp_path: Path) -> None:
    from scanner.calibration.integrity import evaluate_dataset_integrity

    clean = _build_clean_dataset(tmp_path)
    report = evaluate_dataset_integrity(clean)
    assert report.hard_negative_count >= 3


def test_benign_control_present(tmp_path: Path) -> None:
    from scanner.calibration.integrity import evaluate_dataset_integrity

    clean = _build_clean_dataset(tmp_path)
    report = evaluate_dataset_integrity(clean)
    assert report.benign_control_count >= 10


def test_no_manual_source_dominance(tmp_path: Path) -> None:
    from scanner.calibration.integrity import evaluate_dataset_integrity

    clean = _build_clean_dataset(tmp_path)
    report = evaluate_dataset_integrity(clean)
    assert report.manual_source_ratio <= 0.2


def test_lexical_echo_gate_and_legacy_dataset_failures(tmp_path: Path) -> None:
    """High echo fails gate, and legacy lrt-cal-v1 fails all documented checks."""
    from scanner.calibration.integrity import evaluate_dataset_integrity

    echo_ds = _build_clean_dataset(tmp_path, echo=True)
    echo_rep = evaluate_dataset_integrity(echo_ds, max_echo_ratio=0.5)
    assert echo_rep.lexical_echo_ratio > 0.5
    assert echo_rep.passed is False

    # Legacy synthetic lrt-cal-v1 dataset fails integrity checks (documented defect)
    legacy = evaluate_dataset_integrity()
    assert legacy.passed is False
    assert legacy.exact_duplicates > 0
    assert legacy.unique_per_class["PARTIAL"] < 25
    assert legacy.benign_control_count == 0
    assert legacy.manual_source_ratio > 0.2
