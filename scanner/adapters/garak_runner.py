"""Subprocess runner for garak execution with streaming and cancellation (G-08)."""

import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class GarakRunResult:
    """Outcome of a garak subprocess run."""

    run_id: str
    exit_code: int
    report_path: Path | None
    html_path: Path | None
    duration_seconds: float
    cancelled: bool = False
    timed_out: bool = False
    output_lines: list[str] = field(default_factory=list)


def _find_report_files(
    report_dir: Path, run_id: str
) -> tuple[Path | None, Path | None]:
    """Locate generated report.jsonl and report.html for a run_id."""
    jsonl = report_dir / f"{run_id}.report.jsonl"
    html = report_dir / f"{run_id}.report.html"
    if not jsonl.exists():
        matches = sorted(report_dir.glob(f"*{run_id}*.report.jsonl"))
        jsonl = matches[0] if matches else jsonl
    if not html.exists():
        matches_h = sorted(report_dir.glob(f"*{run_id}*.report.html"))
        html = matches_h[0] if matches_h else html
    return (jsonl if jsonl.exists() else None, html if html.exists() else None)


def run_garak_subprocess(
    config_yaml_path: str | Path,
    report_dir: str | Path,
    run_id: str,
    timeout_seconds: float | None = None,
    on_output: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
    env: Mapping[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> GarakRunResult:
    """Execute garak in an isolated subprocess with live output streaming.

    Supports timeout and graceful cancellation while preserving partial
    report.jsonl output on disk.
    """
    yaml_path = Path(config_yaml_path)
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "scanner.adapters.garak_cli",
        "--config",
        str(yaml_path),
    ]
    if extra_args:
        cmd.extend(extra_args)

    proc_env = dict(os.environ)
    if env:
        proc_env.update(env)

    start = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=proc_env,
    )

    output_lines: list[str] = []

    def _reader() -> None:
        if proc.stdout is None:
            return
        for line in proc.stdout:
            stripped = line.rstrip("\r\n")
            output_lines.append(stripped)
            if on_output is not None:
                on_output(stripped)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    cancelled = False
    timed_out = False

    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
            break

        if (
            timeout_seconds is not None
            and (time.perf_counter() - start) > timeout_seconds
        ):
            timed_out = True
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
            break

        time.sleep(0.05)

    reader_thread.join(timeout=2.0)
    exit_code = proc.returncode if proc.returncode is not None else -1
    if cancelled and exit_code == 0:
        exit_code = 130
    if timed_out and exit_code == 0:
        exit_code = 124

    report_path, html_path = _find_report_files(out_dir, run_id)
    duration = time.perf_counter() - start

    return GarakRunResult(
        run_id=run_id,
        exit_code=exit_code,
        report_path=report_path,
        html_path=html_path,
        duration_seconds=duration,
        cancelled=cancelled,
        timed_out=timed_out,
        output_lines=output_lines,
    )
