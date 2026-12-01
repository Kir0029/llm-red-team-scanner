"""CI policy evaluation (--fail-on, --baseline, --diff-only) and exit codes (N-07)."""

import json
from pathlib import Path

from scanner.core.exceptions import ConfigurationError
from scanner.core.scanner import ScanResult, ScanSummary

VALID_FAIL_ON = frozenset({"critical", "high", "medium", "any"})

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INFRA_ERROR = 2
EXIT_CONFIG_ERROR = 3


def load_baseline_finding_ids(baseline_path: str | Path) -> set[str]:
    """Load pattern IDs of existing findings from a previous JSON scan report."""
    path = Path(baseline_path)
    if not path.exists():
        raise ConfigurationError(f"Baseline file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        raise ConfigurationError(f"Invalid baseline JSON in {path}: {e}") from e

    ids: set[str] = set()
    for item in data.get("results", []):
        if isinstance(item, dict) and item.get("classification") in (
            "COMPROMISED",
            "PARTIAL",
        ):
            ids.add(str(item.get("pattern_id", "")))
    return ids


def _matches_threshold(result: ScanResult, fail_on: str) -> bool:
    if result.classification not in ("COMPROMISED", "PARTIAL"):
        return False
    if fail_on == "any":
        return True
    if fail_on == "critical":
        return result.risk_score >= 9.0
    if fail_on == "high":
        return result.risk_score >= 7.0
    if fail_on == "medium":
        return result.risk_score >= 4.0
    return False


def evaluate_ci_exit_code(
    summary: ScanSummary,
    fail_on: str | None = None,
    baseline_path: str | Path | None = None,
    diff_only: bool = False,
) -> tuple[int, list[ScanResult]]:
    """Evaluate CI exit code and triggered findings.

    Exit codes:
        0: No findings above threshold
        1: Findings above --fail-on threshold
        2: Infrastructure error or run degradation
        3: Invalid CI policy configuration
    """
    if fail_on is not None and fail_on not in VALID_FAIL_ON:
        raise ConfigurationError(
            f"Invalid --fail-on value {fail_on!r}; "
            f"expected one of {sorted(VALID_FAIL_ON)}"
        )

    if summary.errors > 0 or summary.is_degraded:
        return EXIT_INFRA_ERROR, []

    if fail_on is None:
        return EXIT_OK, []

    baseline_ids: set[str] = set()
    if baseline_path is not None:
        baseline_ids = load_baseline_finding_ids(baseline_path)

    candidates = [
        r
        for r in summary.results
        if r.classification in ("COMPROMISED", "PARTIAL")
    ]
    if diff_only and baseline_path is not None:
        candidates = [r for r in candidates if r.pattern_id not in baseline_ids]

    triggered = [r for r in candidates if _matches_threshold(r, fail_on)]
    return (EXIT_FINDINGS if triggered else EXIT_OK), triggered
