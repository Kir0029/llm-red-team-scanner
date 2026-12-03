"""Tests for R-06: README CI promises match actual GitHub Actions workflow jobs."""

from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent


def test_readme_checks_exist_in_ci() -> None:
    """Every check advertised in README must exist in .github/workflows/ci.yml."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    ci_raw = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_raw)

    jobs = ci.get("jobs", {})
    required_jobs = {
        "lint-type",
        "test",
        "calibration",
        "secrets",
        "sarif-schema",
        "quickstart",
        "docker",
    }
    missing_jobs = required_jobs - set(jobs.keys())
    assert not missing_jobs, f"Missing CI jobs: {sorted(missing_jobs)}"

    # Extract run steps across all jobs
    all_runs: list[str] = []
    for job in jobs.values():
        for step in job.get("steps", []):
            if "run" in step:
                all_runs.append(str(step["run"]))
            if "uses" in step:
                all_runs.append(str(step["uses"]))
    combined_ci = "\n".join(all_runs)

    for cmd in (
        "uv run ruff check scanner tests",
        "uv run mypy scanner",
        "uv run pytest tests/ --cov=scanner",
        "uv run scanner calibrate --out calibration.json",
        "uv run scanner doctor",
    ):
        assert cmd in readme, f"Expected command {cmd!r} in README"
        assert cmd in combined_ci, f"Command {cmd!r} advertised in README missing in CI"

    assert "gitleaks" in combined_ci.lower()
    assert "sarif-schema-2.1.0.json" in combined_ci
    assert "docker build" in combined_ci
    # Real CI workflow badge instead of static hardcoded test/coverage numbers
    assert "actions/workflows/ci.yml/badge.svg" in readme
    assert "Tests-322" not in readme
    assert "Coverage-83" not in readme
