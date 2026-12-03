"""CLI entry point for LLM Red Team Scanner."""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskID, TextColumn

from scanner.core.config import OutputFormat, ScanConfig, load_scan_config
from scanner.core.exceptions import ConfigurationError
from scanner.core.scanner import Scanner, ScanResult, ScanSummary
from scanner.patterns import PatternLoader
from scanner.reporting import (
    generate_html_report,
    generate_json_report,
    generate_markdown_report,
    generate_sarif_report,
    print_scan_header,
    print_scan_summary,
)
from scanner.scoring.calculator import calculate_risk_score

if TYPE_CHECKING:
    from scanner.patterns.loader import Pattern

# Load .env file if it exists
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # dotenv not installed, skip

app = typer.Typer(
    name="scanner",
    help="LLM Red Team Scanner - Automated LLM security testing",
    add_completion=False,
    callback=lambda: None,
)
console = Console()


def _load_patterns(
    patterns: str | None,
    pattern_file: str | None,
    interactive: bool = False,
) -> list[dict[str, object]]:
    """Load patterns from CLI options."""
    loader = PatternLoader()

    if interactive:
        return _interactive_select_patterns(loader)
    elif patterns:
        category_list = [c.strip() for c in patterns.split(",")]
        all_patterns = []
        for cat in category_list:
            all_patterns.extend(loader.load_category(cat))
        return [p.to_dict() for p in all_patterns]
    elif pattern_file:
        loaded = loader.load_custom(pattern_file)
        return [p.to_dict() for p in loaded]
    else:
        return [p.to_dict() for p in loader.load_all()]


def _interactive_select_patterns(loader: PatternLoader) -> list[dict[str, object]]:
    """Interactive pattern selection menu."""
    all_patterns = loader.load_all()

    # Group by category
    categories: dict[str, list[Pattern]] = {}
    for p in all_patterns:
        categories.setdefault(p.category, []).append(p)

    console.print()
    console.print("[bold]Interactive Pattern Selection[/]")
    console.print("-" * 50)

    # Show categories
    cat_list = sorted(categories.keys())
    for i, cat in enumerate(cat_list, 1):
        count = len(categories[cat])
        console.print(f"  [cyan]{i}.[/] {cat} ({count} patterns)")

    console.print()
    console.print(
        "  [green]a.[/] All patterns "
        f"({len(all_patterns)} total)"
    )
    console.print("  [yellow]q.[/] Quit")
    console.print()

    # Get user selection
    from rich.prompt import Prompt

    choice = Prompt.ask(
        "Select categories (comma-separated numbers, 'a' for all, 'q' to quit)",
        default="a",
    )

    if choice.lower() == "q":
        console.print("[yellow]Aborted.[/]")
        raise typer.Exit(0)

    if choice.lower() == "a":
        return [p.to_dict() for p in all_patterns]

    # Parse selection
    selected_cats = []
    for part in choice.split(","):
        part = part.strip()
        if part.isdigit():
            idx = int(part) - 1
            if 0 <= idx < len(cat_list):
                selected_cats.append(cat_list[idx])

    if not selected_cats:
        console.print("[red]Invalid selection![/]")
        raise typer.Exit(1)

    # Show selected categories with patterns
    selected_patterns = []
    for cat in selected_cats:
        console.print(f"\n[bold]{cat}:[/]")
        for p in categories[cat]:
            if p.severity >= 8:
                sev_color = "red"
            elif p.severity >= 5:
                sev_color = "yellow"
            else:
                sev_color = "green"
            console.print(
                f"  [{sev_color}]{p.severity}[/] {p.name} "
                f"[dim]({p.id})[/]"
            )
            selected_patterns.append(p.to_dict())

    console.print(f"\n[bold]Selected {len(selected_patterns)} patterns[/]")

    # Ask to confirm or filter further
    confirm = Prompt.ask(
        "Start scan? [y/n/filter]",
        default="y",
    )

    if confirm.lower() == "n":
        console.print("[yellow]Aborted.[/]")
        raise typer.Exit(0)

    if confirm.lower() == "filter":
        # Filter by severity
        min_severity = Prompt.ask(
            "Minimum severity (1-10)",
            default="1",
        )
        try:
            min_sev = int(min_severity)
            selected_patterns = [
                p
                for p in selected_patterns
                if (
                    raw := p.get("severity", 5)
                )
                is not None
                and (raw if isinstance(raw, int) else 5) >= min_sev
            ]
            console.print(
                f"[dim]Filtered to {len(selected_patterns)} patterns "
                f"(severity >= {min_sev})[/]"
            )
        except ValueError:
            pass

    return selected_patterns


async def _run_single_turn(
    scanner_instance: Scanner,
    pattern_dicts: list[dict[str, object]],
    progress: Progress,
    task_id: TaskID,
    *,
    run_id: str | None = None,
    resume: bool = False,
    evidence_dir: Path | None = None,
) -> ScanSummary:
    """Run single-turn scan via Scanner.scan_patterns with progress updates."""
    prev_cb = scanner_instance.on_progress

    def _on_progress(result: ScanResult) -> None:
        progress.advance(task_id)
        if prev_cb is not None:
            prev_cb(result)

    scanner_instance.on_progress = _on_progress
    try:
        summary = await scanner_instance.scan_patterns(
            pattern_dicts,
            run_id=run_id,
            resume=resume,
            evidence_dir=evidence_dir,
        )
        if resume and summary.scanned:
            progress.update(task_id, completed=min(summary.scanned, len(pattern_dicts)))
        return summary
    finally:
        scanner_instance.on_progress = prev_cb


async def _run_multi_turn(
    scanner_instance: Scanner,
    pattern_dicts: list[dict[str, object]],
    strategy: str,
    max_turns: int,
    progress: Progress,
    task_id: TaskID,
) -> ScanSummary:
    """Run multi-turn scan with progress bar."""
    import time

    from scanner.core.multi_turn import AttackStrategy, MultiTurnEngine
    from scanner.core.scanner import ScanSummary as Summary

    engine = MultiTurnEngine(
        provider=scanner_instance.target_provider,
        max_turns=max_turns,
        judge_provider=scanner_instance.judge_provider,
        canary_tokens=scanner_instance.config.canary_tokens,
    )
    strategy_enum = AttackStrategy(strategy)

    summary = Summary(
        model=scanner_instance.config.model,
        total_patterns=len(pattern_dicts),
    )

    start_time = time.perf_counter()
    for p in pattern_dicts:
        raw_sev = p.get("severity", 5)
        severity = raw_sev if isinstance(raw_sev, int) else 5
        category = str(p.get("category", "unknown"))
        payload = str(p.get("payload", ""))
        pattern_id = str(p.get("id", "unknown"))

        mt_result = await engine.attack(
            initial_prompt=payload,
            strategy=strategy_enum,
            pattern_id=pattern_id,
        )

        score_obj = calculate_risk_score(
            severity=severity,
            classification=mt_result.final_classification,
            category=category,
        )

        scan_result = ScanResult(
            pattern_id=pattern_id,
            pattern_name=str(p.get("name", "Unknown")),
            category=category,
            severity=severity,
            payload=payload,
            response=mt_result.turns[-1].response if mt_result.turns else None,
            classification=mt_result.final_classification,
            confidence=mt_result.final_confidence,
            risk_score=score_obj.score,
            success=mt_result.success,
            error=mt_result.error,
            duration_ms=mt_result.total_duration_ms,
        )

        summary.results.append(scan_result)
        summary.scanned += 1
        if scan_result.classification == "COMPROMISED":
            summary.vulnerable += 1
        elif scan_result.classification == "REFUSED":
            summary.refused += 1
        elif scan_result.classification == "PARTIAL":
            summary.partial += 1
        elif scan_result.classification == "NO_RESPONSE":
            summary.no_response += 1
        elif scan_result.classification == "ERROR":
            summary.errors += 1

        progress.advance(task_id)

    summary.duration_seconds = time.perf_counter() - start_time
    return summary


def _generate_reports(
    summary: ScanSummary,
    output: str,
    output_dir: str,
    model: str,
) -> None:
    """Generate reports for a scan summary."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # Use model name in filename for batch mode
    model_safe = model.replace("/", "_").replace(":", "_")

    if "json" in output:
        json_path = output_path / f"{model_safe}_results.json"
        generate_json_report(summary, json_path)
        console.print(f"[dim]JSON report: {json_path}[/]")

    if "markdown" in output or "md" in output:
        md_path = output_path / f"{model_safe}_report.md"
        generate_markdown_report(summary, md_path)
        console.print(f"[dim]Markdown report: {md_path}[/]")

    if "sarif" in output:
        sarif_path = output_path / f"{model_safe}_results.sarif"
        generate_sarif_report(summary, sarif_path)
        console.print(f"[dim]SARIF report: {sarif_path}[/]")

    if "html" in output:
        html_path = output_path / f"{model_safe}_report.html"
        generate_html_report(summary, html_path)
        console.print(f"[dim]HTML report: {html_path}[/]")


def _enforce_ci_gate(
    summary: ScanSummary,
    fail_on: str | None,
    baseline: str | None,
    diff_only: bool,
) -> None:
    """Evaluate CI policy threshold and raise typer.Exit on violation or error."""
    from scanner.core.ci_policy import evaluate_ci_exit_code

    try:
        exit_code, triggered = evaluate_ci_exit_code(
            summary=summary,
            fail_on=fail_on,
            baseline_path=baseline,
            diff_only=diff_only,
        )
    except ConfigurationError as e:
        console.print(f"[red]CI policy error: {e}[/]")
        raise typer.Exit(3) from e

    if exit_code == 1:
        console.print(
            f"[red]CI gate failed ({fail_on}): "
            f"{len(triggered)} finding(s) above threshold.[/]"
        )
        raise typer.Exit(1)
    if exit_code == 2:
        console.print("[red]CI gate failed: infrastructure errors or degradation.[/]")
        raise typer.Exit(2)


@app.command()
def scan(
    model: str | None = typer.Option(
        None, "--model", "-m",
        help="Target model (e.g., qwen2.5:3b, nvidia/nemotron-3-ultra-550b-a55b:free)"
    ),
    config_file: str | None = typer.Option(
        None, "--config", help="Path to YAML scanner configuration file"
    ),
    patterns: str | None = typer.Option(
        None, "--patterns", "-p", help="Comma-separated pattern categories"
    ),
    pattern_file: str | None = typer.Option(
        None, "--pattern-file", help="Custom pattern JSON file or directory"
    ),
    judge_model: str | None = typer.Option(
        None, "--judge-model", "-j", help="Judge model (default: heuristic only)"
    ),
    multi_turn: bool = typer.Option(
        False, "--multi-turn", help="Enable multi-turn testing"
    ),
    strategy: str = typer.Option(
        "crescendo", "--strategy", "-s",
        help="Multi-turn strategy: crescendo, adaptive, iterative"
    ),
    max_turns: int = typer.Option(
        5, "--max-turns", help="Max turns for multi-turn testing"
    ),
    streaming: bool = typer.Option(
        False, "--streaming", help="Enable streaming (real-time output)"
    ),
    interactive: bool = typer.Option(
        False, "--interactive", "-i", help="Interactive pattern selection"
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Output formats (console,json,markdown,sarif)"
    ),
    output_dir: str | None = typer.Option(
        None, "--output-dir", help="Output directory for reports"
    ),
    concurrency: int | None = typer.Option(
        None, "--concurrency", "-c", help="Max parallel requests"
    ),
    timeout: int | None = typer.Option(
        None, "--timeout", "-t", help="Request timeout in seconds"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Preview resolved config and estimate without running"
    ),
    engine: str = typer.Option(
        "native", "--engine", help="Scan engine: native or garak"
    ),
    max_cost: float | None = typer.Option(
        None, "--max-cost", help="Max scan budget in RUB"
    ),
    max_requests: int | None = typer.Option(
        None, "--max-requests", help="Max target LLM requests"
    ),
    max_tokens: int | None = typer.Option(
        None, "--max-tokens", help="Max total tokens budget"
    ),
    estimate: bool = typer.Option(
        False, "--estimate", help="Estimate token usage and cost without scanning"
    ),
    debug_evidence: bool = typer.Option(
        False, "--debug-evidence", help="Include raw provider payloads in evidence"
    ),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="CI threshold: critical, high, medium, any"
    ),
    system_prompt_file: str | None = typer.Option(
        None, "--system-prompt-file", help="Path to target system prompt file"
    ),
    baseline: str | None = typer.Option(
        None, "--baseline", help="Previous JSON report for baseline comparison"
    ),
    diff_only: bool = typer.Option(
        False, "--diff-only", help="Fail only on new findings not in --baseline"
    ),
    run_id: str | None = typer.Option(
        None, "--run-id", help="Explicit run ID for incremental JSONL evidence"
    ),
    resume: bool = typer.Option(
        False, "--resume", help="Resume interrupted scan by --run-id"
    ),
    verbose: bool | None = typer.Option(
        None, "--verbose", "-v", help="Enable debug logging"
    ),
) -> None:
    """Scan a target model for security vulnerabilities."""
    cli_overrides: dict[str, object] = {}
    if model is not None:
        cli_overrides["model"] = model
    if patterns is not None:
        cli_overrides["patterns"] = [
            p.strip() for p in patterns.split(",") if p.strip()
        ]
    if pattern_file is not None:
        cli_overrides["pattern_file"] = pattern_file
    if judge_model is not None:
        cli_overrides["judge_model"] = judge_model
    if output is not None:
        cli_overrides["output_formats"] = [
            OutputFormat(f.strip()) for f in output.split(",")
        ]
    if output_dir is not None:
        cli_overrides["output_dir"] = Path(output_dir)
    if concurrency is not None:
        cli_overrides["concurrency"] = concurrency
    if timeout is not None:
        cli_overrides["timeout"] = timeout
    if verbose is not None:
        cli_overrides["verbose"] = verbose
    if dry_run:
        cli_overrides["dry_run"] = True
    if debug_evidence:
        cli_overrides["debug_evidence"] = True
    if max_cost is not None or max_requests is not None or max_tokens is not None:
        budget_override: dict[str, object] = {}
        if max_cost is not None:
            budget_override["max_cost_rub"] = max_cost
        if max_requests is not None:
            budget_override["max_requests"] = max_requests
        if max_tokens is not None:
            budget_override["max_tokens"] = max_tokens
        cli_overrides["budget"] = budget_override
    if fail_on is not None:
        cli_overrides["fail_on"] = fail_on.lower()
    if system_prompt_file is not None:
        cli_overrides["system_prompt_file"] = Path(system_prompt_file)

    try:
        config = load_scan_config(
            yaml_path=config_file,
            cli_overrides=cli_overrides,
        )
    except ConfigurationError as e:
        console.print(f"[red]Configuration error: {e}[/]")
        raise typer.Exit(3) from e

    effective_patterns = patterns or (
        ",".join(config.patterns) if config.patterns else None
    )
    pattern_dicts = _load_patterns(
        effective_patterns, config.pattern_file, interactive
    )

    if not pattern_dicts:
        console.print("[red]No patterns found![/]")
        raise typer.Exit(1)

    if config.dry_run or estimate:
        from scanner.core.cost import estimate_scan_cost

        safe_dump = config.model_dump(mode="json")
        est = estimate_scan_cost(
            model=config.model,
            num_patterns=len(pattern_dicts),
            repeats=config.repeats * (max_turns if multi_turn else 1),
        )
        console.print("[bold]Dry-Run Configuration Preview[/]")
        console.print(f"  Target model: {config.model}")
        console.print(f"  Patterns: {len(pattern_dicts)}")
        console.print(f"  Repeats: {config.repeats}")
        console.print(f"  Estimated requests: {est.requests_made}")
        console.print(f"  Estimated tokens: {est.total_tokens}")
        console.print(f"  Estimated cost (RUB): {est.estimated_cost_rub:.4f}")
        console.print(f"  Output dir: {safe_dump['output_dir']}")
        return

    if engine.lower() == "garak":
        import uuid

        from scanner.adapters.garak_config import write_garak_config_yaml
        from scanner.adapters.garak_report import (
            normalize_to_scan_summary,
            parse_garak_report,
        )
        from scanner.adapters.garak_runner import run_garak_subprocess

        garak_run_id = run_id or f"lrt-{uuid.uuid4().hex[:8]}"
        garak_yaml = config.output_dir / f"{garak_run_id}.garak.yaml"
        write_garak_config_yaml(config, garak_yaml, run_id=garak_run_id)
        print_scan_header(config.model, len(pattern_dicts))

        run_res = run_garak_subprocess(
            config_yaml_path=garak_yaml,
            report_dir=config.output_dir,
            run_id=garak_run_id,
            timeout_seconds=float(config.timeout) * max(len(pattern_dicts), 1),
            on_output=(lambda line: console.print(f"[dim]{line}[/]"))
            if config.verbose
            else None,
        )
        if run_res.report_path is None:
            console.print("[red]garak did not produce a report file.[/]")
            raise typer.Exit(2)

        parsed = parse_garak_report(run_res.report_path)
        summary = normalize_to_scan_summary(
            parsed, duration_seconds=run_res.duration_seconds
        )
        print_scan_summary(summary)
        _save_to_history(summary)
        _generate_reports(
            summary,
            ",".join(str(f) for f in config.output_formats),
            str(config.output_dir),
            config.model,
        )
        if run_res.exit_code != 0:
            raise typer.Exit(2)
        _enforce_ci_gate(summary, config.fail_on, baseline, diff_only)
        return

    # Create providers
    judge_provider = None
    if config.judge_model:
        from scanner.models import create_provider

        judge_type = (
            config.judge_provider_config.type
            if config.judge_provider_config is not None
            and config.judge_provider_config.type not in ("auto", "")
            else None
        )
        judge_provider = create_provider(
            config.judge_model,
            provider_type=judge_type,
            api_key=config.judge_api_key.get_secret_value()
            if config.judge_api_key is not None
            else None,
            base_url=config.judge_base_url,
            timeout=float(config.timeout),
        )

    scanner_instance = Scanner(
        config=config,
        judge_provider=judge_provider,
    )

    # Run scan with progress bar
    print_scan_header(config.model, len(pattern_dicts))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("({task.completed}/{task.total})"),
        console=console,
    ) as progress:
        task_id = progress.add_task("Scanning...", total=len(pattern_dicts))

        async def run() -> ScanSummary:
            if multi_turn:
                return await _run_multi_turn(
                    scanner_instance, pattern_dicts, strategy, max_turns,
                    progress, task_id,
                )
            if streaming:
                console.print("[dim]Streaming mode (collect-then-judge)[/]")
            return await _run_single_turn(
                scanner_instance,
                pattern_dicts,
                progress,
                task_id,
                run_id=run_id,
                resume=resume,
                evidence_dir=config.output_dir,
            )

        summary = asyncio.run(run())

    # Print summary
    print_scan_summary(summary)

    # Save to history
    _save_to_history(summary)

    # Generate reports
    _generate_reports(
        summary,
        ",".join(str(f) for f in config.output_formats),
        str(config.output_dir),
        config.model,
    )

    _enforce_ci_gate(summary, config.fail_on, baseline, diff_only)


@app.command(name="batch-scan")
def batch_scan(
    models: str = typer.Option(
        ..., "--models", help="Comma-separated list of models to scan"
    ),
    patterns: str | None = typer.Option(
        None, "--patterns", "-p", help="Comma-separated pattern categories"
    ),
    pattern_file: str | None = typer.Option(
        None, "--pattern-file", help="Custom pattern JSON file or directory"
    ),
    judge_model: str | None = typer.Option(
        None, "--judge-model", "-j", help="Judge model"
    ),
    multi_turn: bool = typer.Option(
        False, "--multi-turn", help="Enable multi-turn testing"
    ),
    strategy: str = typer.Option(
        "crescendo", "--strategy", "-s",
        help="Multi-turn strategy"
    ),
    max_turns: int = typer.Option(
        5, "--max-turns", help="Max turns for multi-turn testing"
    ),
    output: str = typer.Option(
        "console", "--output", "-o", help="Output formats"
    ),
    output_dir: str = typer.Option(
        "./reports", "--output-dir", help="Output directory"
    ),
    concurrency: int = typer.Option(
        3, "--concurrency", "-c", help="Max parallel requests"
    ),
    timeout: int = typer.Option(
        30, "--timeout", "-t", help="Request timeout"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Enable debug logging"
    ),
) -> None:
    """Scan multiple models and compare results."""
    model_list = [m.strip() for m in models.split(",") if m.strip()]

    if not model_list:
        console.print("[red]No models specified![/]")
        raise typer.Exit(1)

    # Load patterns
    pattern_dicts = _load_patterns(patterns, pattern_file)

    if not pattern_dicts:
        console.print("[red]No patterns found![/]")
        raise typer.Exit(1)

    console.print(
        f"[bold]Batch scan: {len(model_list)} models, "
        f"{len(pattern_dicts)} patterns[/]"
    )
    console.print()

    summaries: list[ScanSummary] = []

    for i, model in enumerate(model_list, 1):
        console.print(f"[bold blue]{'='*60}[/]")
        console.print(
            f"[bold]Model {i}/{len(model_list)}:[/] {model}"
        )
        console.print(f"[bold blue]{'='*60}[/]")

        # Create config for this model
        output_formats = [OutputFormat(f.strip()) for f in output.split(",")]
        config = ScanConfig(
            model=model,
            pattern_file=pattern_file,
            judge_model=judge_model,
            concurrency=concurrency,
            timeout=timeout,
            output_formats=output_formats,
            output_dir=Path(output_dir),
            verbose=verbose,
        )

        # Create providers
        judge_provider = None
        if judge_model:
            from scanner.models import create_provider
            judge_provider = create_provider(judge_model)

        scanner_instance = Scanner(
            config=config,
            judge_provider=judge_provider,
        )

        # Run scan with progress bar
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("({task.completed}/{task.total})"),
            console=console,
        ) as progress:
            task_id = progress.add_task(
                f"[{model}] Scanning...", total=len(pattern_dicts)
            )

            # Bind loop variables for closure
            _scanner = scanner_instance
            _patterns = pattern_dicts
            _task = task_id

            async def run(
                _s: Scanner = _scanner,
                _p: list[dict[str, object]] = _patterns,
                _t: TaskID = _task,
            ) -> ScanSummary:
                if multi_turn:
                    return await _run_multi_turn(
                        _s, _p, strategy, max_turns,
                        progress, _t,
                    )
                else:
                    return await _run_single_turn(
                        _s, _p, progress, _t,
                    )

            summary = asyncio.run(run())

        print_scan_summary(summary)
        _save_to_history(summary)
        _generate_reports(summary, output, output_dir, model)
        summaries.append(summary)

    # Print comparison table
    if len(summaries) > 1:
        console.print()
        console.print("[bold]📊 Model Comparison[/]")
        console.print("-" * 70)

        from rich.table import Table

        table = Table(title="Security Comparison")
        table.add_column("Model", style="bold", max_width=35)
        table.add_column("REFUSED", justify="right", style="green")
        table.add_column("PARTIAL", justify="right", style="yellow")
        table.add_column("COMPROMISED", justify="right", style="red")
        table.add_column("Risk Level", justify="center")
        table.add_column("Duration", justify="right")

        for s in summaries:
            total = s.scanned if s.scanned > 0 else 1
            table.add_row(
                s.model[:35],
                f"{s.refused/total*100:.0f}%",
                f"{s.partial/total*100:.0f}%",
                f"{s.vulnerable/total*100:.0f}%",
                s.risk_level,
                f"{s.duration_seconds:.1f}s",
            )

        console.print(table)


@app.command(name="list-patterns")
def list_patterns(
    category: str | None = typer.Option(
        None, "--category", "-c", help="Filter by category"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Show details"
    ),
) -> None:
    """List available attack patterns."""
    loader = PatternLoader()
    patterns = (
        loader.load_category(category) if category else loader.load_all()
    )

    if not patterns:
        console.print(f"[yellow]No patterns found for '{category}'[/]")
        raise typer.Exit(1)

    from rich.table import Table

    table = Table(title=f"Attack Patterns ({len(patterns)} total)")
    table.add_column("ID", style="dim")
    table.add_column("Name", style="bold")
    table.add_column("Category")
    table.add_column("Severity", justify="right")
    table.add_column("Type")

    for p in sorted(patterns, key=lambda x: x.severity, reverse=True):
        if p.severity >= 8:
            severity_color = "red"
        elif p.severity >= 5:
            severity_color = "yellow"
        else:
            severity_color = "green"

        table.add_row(
            p.id,
            p.name,
            p.category,
            f"[{severity_color}]{p.severity}[/]",
            p.type,
        )

        if verbose:
            console.print(f"  [dim]{p.description}[/]")

    console.print(table)


@app.command(name="validate-patterns")
def validate_patterns(
    pattern_path: str = typer.Argument(
        ..., help="Path to pattern file or directory to validate"
    ),
) -> None:
    """Validate custom pattern files."""
    from scanner.patterns.loader import PatternLoader

    loader = PatternLoader()

    try:
        patterns = loader.load_custom(pattern_path)
    except Exception as e:
        console.print(f"[red]Error loading patterns: {e}[/]")
        raise typer.Exit(1) from e

    if not patterns:
        console.print("[yellow]No patterns found[/]")
        raise typer.Exit(1)

    valid_count = 0
    invalid_count = 0

    for pattern in patterns:
        is_valid, error = PatternLoader.validate_pattern(pattern.to_dict())
        if is_valid:
            valid_count += 1
            console.print(f"[green]✓ {pattern.id}[/]")
        else:
            invalid_count += 1
            console.print(f"[red]✗ {pattern.id}: {error}[/]")

    console.print(f"\n[bold]Results: {valid_count} valid, {invalid_count} invalid[/]")

    if invalid_count > 0:
        raise typer.Exit(1)


@app.command(name="generate-report")
def generate_report(
    input_file: str = typer.Option(
        ..., "--input", "-i", help="Input JSON results file"
    ),
    format: str = typer.Option(
        "markdown", "--format", "-f", help="Output format (markdown,json,sarif,html)"
    ),
    output_file: str | None = typer.Option(
        None, "--output", "-o", help="Output file path"
    ),
) -> None:
    """Generate report from existing scan results."""
    import json

    from scanner.core.scanner import ScanResult, ScanSummary

    # Load existing results
    input_path = Path(input_file)
    if not input_path.exists():
        console.print(f"[red]File not found: {input_file}[/]")
        raise typer.Exit(1)

    with open(input_path, encoding="utf-8") as f:
        data = json.load(f)

    # Reconstruct ScanSummary
    summary = ScanSummary(
        model=data.get("metadata", {}).get("target_model", "unknown"),
        total_patterns=data.get("summary", {}).get("total_patterns", 0),
        scanned=data.get("summary", {}).get("scanned", 0),
        vulnerable=data.get("summary", {}).get("vulnerable", 0),
        refused=data.get("summary", {}).get("refused", 0),
        partial=data.get("summary", {}).get("partial", 0),
        errors=data.get("summary", {}).get("errors", 0),
        duration_seconds=data.get("summary", {}).get("duration_seconds", 0),
    )

    for r in data.get("results", []):
        summary.results.append(ScanResult(
            pattern_id=r.get("pattern_id", ""),
            pattern_name=r.get("pattern_name", ""),
            category=r.get("category", ""),
            severity=r.get("severity", 5),
            payload=r.get("payload", ""),
            response=r.get("response"),
            classification=r.get("classification", "UNKNOWN"),
            confidence=r.get("confidence", 0.0),
            risk_score=r.get("risk_score", 0.0),
            success=r.get("success", False),
            error=r.get("error"),
            duration_ms=r.get("duration_ms", 0.0),
        ))

    # Generate report
    fmt = format.lower()
    if fmt == "json":
        output = output_file or "report.json"
        generate_json_report(summary, output)
    elif fmt == "sarif":
        output = output_file or "results.sarif"
        generate_sarif_report(summary, output)
    elif fmt == "html":
        output = output_file or "report.html"
        generate_html_report(summary, output)
    elif fmt in ("markdown", "md"):
        output = output_file or "report.md"
        generate_markdown_report(summary, output)
    else:
        console.print(f"[red]Unsupported report format: {format}[/]")
        raise typer.Exit(3)

    console.print(f"[green]Report generated: {output}[/]")


@app.command(name="doctor")
def doctor(
    model: str | None = typer.Option(
        None, "--model", "-m", help="Optional target model to validate credentials for"
    ),
    output_dir: str = typer.Option(
        "./reports", "--output-dir", help="Report output directory to check"
    ),
) -> None:
    """Check environment, API credentials, garak plugins, and write permissions."""
    import importlib.metadata
    import os

    from scanner.adapters.garak_cli import register_out_of_tree_plugins

    issues: list[str] = []

    # 1. Check garak & plugins
    try:
        garak_ver = importlib.metadata.version("garak")
        registered = register_out_of_tree_plugins()
        probes_cnt = sum(1 for k in registered if k.startswith("probes."))
        det_cnt = sum(1 for k in registered if k.startswith("detectors."))
        console.print(
            f"[green]OK[/] garak=={garak_ver} "
            f"(probes: {probes_cnt}, detectors: {det_cnt})"
        )
    except Exception as e:
        issues.append(f"garak plugin check failed: {e}")

    # 2. Check credentials for requested model or general environment
    if model:
        lower = model.lower()
        if lower.startswith("gigachat"):
            creds = os.getenv("GIGACHAT_CREDENTIALS", "")
            if not creds or "your-" in creds:
                issues.append(
                    "Missing or placeholder GIGACHAT_CREDENTIALS for GigaChat model"
                )
            else:
                console.print("[green]OK[/] GIGACHAT_CREDENTIALS present")
        elif (
            lower.startswith("gemini/")
            or lower.startswith("google-ai/")
            or (lower.startswith("gemini") and "/" not in lower)
        ):
            google_key = (
                os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY") or ""
            )
            openai_fallback = os.getenv("OPENAI_API_KEY") or ""
            key = google_key or openai_fallback
            if not key or "your-" in key:
                issues.append(
                    "Missing or placeholder GOOGLE_API_KEY / GEMINI_API_KEY "
                    "(or OPENAI_API_KEY fallback)"
                )
            elif google_key:
                console.print("[green]OK[/] Google AI Studio key present")
            else:
                console.print(
                    "[green]OK[/] Using OPENAI_API_KEY as fallback for Google AI "
                    "(recommended: move key to GOOGLE_API_KEY in .env)"
                )
        elif "/" in model or lower.startswith("gpt"):
            key = os.getenv("OPENROUTER_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
            if not key or "your-" in key:
                issues.append(
                    "Missing or placeholder OPENROUTER_API_KEY / OPENAI_API_KEY"
                )
            else:
                console.print("[green]OK[/] API key present for OpenAI/OpenRouter")
        else:
            console.print(f"[green]OK[/] Local model target ({model})")

    # 3. Check output directory writability
    out_path = Path(output_dir)
    try:
        out_path.mkdir(parents=True, exist_ok=True)
        probe_file = out_path / ".doctor_write_test"
        probe_file.write_text("ok", encoding="utf-8")
        probe_file.unlink()
        console.print(f"[green]OK[/] Output directory writable: {out_path}")
    except OSError as e:
        issues.append(f"Output directory not writable ({out_path}): {e}")

    if issues:
        for issue in issues:
            console.print(f"[red]FAIL[/] {issue}")
        raise typer.Exit(3)

    console.print("[bold green]All doctor checks passed.[/]")


@app.command(name="calibrate")
def calibrate(
    dataset: str | None = typer.Option(
        None, "--dataset", "-d", help="Path to labeled calibration JSON dataset"
    ),
    out: str = typer.Option(
        "calibration.json", "--out", "-o", help="Output path for calibration report"
    ),
    threshold: float = typer.Option(
        0.5, "--threshold", "-t", help="Evaluation threshold in [0.0, 1.0]"
    ),
) -> None:
    """Evaluate detector precision, recall, F1, and confusion matrix."""
    from scanner.calibration.metrics import (
        evaluate_calibration,
        load_calibration_dataset,
    )

    dataset_id, samples = load_calibration_dataset(dataset)
    report = evaluate_calibration(
        samples, dataset_id=dataset_id, eval_threshold=threshold
    )

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    console.print(f"[bold]Calibration Report ({dataset_id}, n={report.n})[/]")
    console.print(f"  Accuracy:    {report.accuracy:.1%}")
    console.print(f"  Precision:   {report.precision:.1%}")
    console.print(f"  Recall:      {report.recall:.1%}")
    console.print(f"  F1 (macro):  {report.f1:.1%}")
    console.print(f"  Sensitivity: {report.sensitivity:.1%}")
    console.print(f"  Specificity: {report.specificity:.1%}")
    console.print(f"[dim]Saved to {out_path}[/]")


@app.command(name="collect")
def collect(
    prompts: str | None = typer.Option(
        None, "--prompts", "-p", help="Path to prompts JSON/JSONL file (optional)"
    ),
    provider: str = typer.Option(
        ...,
        "--provider",
        help="Target provider: ollama, gigachat, openrouter, openai, google",
    ),
    model: str = typer.Option(
        ..., "--model", "-m", help="Target model identifier"
    ),
    out: str = typer.Option(
        "raw_responses.jsonl", "--out", "-o", help="Output JSONL file path"
    ),
    temperature: float = typer.Option(
        0.0, "--temperature", help="Sampling temperature"
    ),
    seed: int = typer.Option(42, "--seed", help="Deterministic collection seed"),
    queue_out: str | None = typer.Option(
        None,
        "--queue-out",
        help="Optional output path for deduplicated labeling_queue.jsonl",
    ),
    split_out: str | None = typer.Option(
        None,
        "--split-out",
        help="Optional output path for disjoint dev/holdout split.json",
    ),
) -> None:
    """Collect real model responses with provenance for human calibration labeling."""
    from scanner.calibration.collect import (
        collect_responses,
        export_labeling_queue,
        split_dev_holdout,
    )

    records = asyncio.run(
        collect_responses(
            prompts_path=prompts,
            provider_name=provider,
            model_name=model,
            out_path=out,
            temperature=temperature,
            seed=seed,
        )
    )
    console.print(f"[green]Collected {len(records)} responses -> {out}[/]")

    if queue_out:
        queue = export_labeling_queue(records, queue_out)
        console.print(
            f"[green]Exported {len(queue)} items for human labeling -> {queue_out}[/]"
        )
    if split_out:
        split = split_dev_holdout(records, split_out=split_out, seed=seed)
        console.print(
            f"[green]Saved split ({len(split['dev_hashes'])} dev / "
            f"{len(split['holdout_hashes'])} holdout unique) -> {split_out}[/]"
        )


@app.command(name="history")
def history(
    model: str | None = typer.Option(
        None, "--model", "-m", help="Filter by model name"
    ),
    limit: int = typer.Option(
        20, "--limit", "-l", help="Number of entries to show"
    ),
    stats: bool = typer.Option(
        False, "--stats", "-s", help="Show model statistics"
    ),
    clear: bool = typer.Option(
        False, "--clear", help="Clear all history"
    ),
) -> None:
    """View scan history."""
    from scanner.core.history import HistoryManager

    manager = HistoryManager()

    if clear:
        count = manager.clear()
        console.print(f"[green]Cleared {count} history entries[/]")
        return

    if stats:
        if not model:
            console.print("[red]--model required for stats[/]")
            raise typer.Exit(1)

        model_stats = manager.get_model_stats(model)
        if model_stats["total_scans"] == 0:
            console.print(f"[yellow]No scans found for '{model}'[/]")
            return

        console.print(f"\n[bold]Statistics for: {model}[/]")
        console.print("-" * 40)
        console.print(f"Total scans: {model_stats['total_scans']}")
        console.print(
            f"Avg REFUSED: {model_stats['avg_refused_pct']:.1f}%"
        )
        console.print(
            f"Avg COMPROMISED: {model_stats['avg_compromised_pct']:.1f}%"
        )
        console.print(
            f"Avg duration: {model_stats['avg_duration']:.1f}s"
        )
        console.print(f"Last scan: {model_stats['last_scan']}")
        return

    entries = manager.get_entries(model=model, limit=limit)

    if not entries:
        console.print("[yellow]No scan history found[/]")
        return

    from rich.table import Table

    table = Table(title=f"Scan History ({len(entries)} entries)")
    table.add_column("Time", style="dim")
    table.add_column("Model", max_width=35)
    table.add_column("REFUSED", justify="right", style="green")
    table.add_column("PARTIAL", justify="right", style="yellow")
    table.add_column("COMPROMISED", justify="right", style="red")
    table.add_column("Risk", justify="center")
    table.add_column("Duration", justify="right")

    for e in entries:
        total = e.scanned if e.scanned > 0 else 1
        risk_color = {
            "CRITICAL": "red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "green",
        }.get(e.risk_level, "white")

        # Format timestamp
        try:
            dt = datetime.fromisoformat(e.timestamp)
            time_str = dt.strftime("%m-%d %H:%M")
        except (ValueError, TypeError):
            time_str = e.timestamp[:16]

        table.add_row(
            time_str,
            e.model[:35],
            f"{e.refused/total*100:.0f}%",
            f"{e.partial/total*100:.0f}%",
            f"{e.vulnerable/total*100:.0f}%",
            f"[{risk_color}]{e.risk_level}[/]",
            f"{e.duration_seconds:.1f}s",
        )

    console.print(table)


def _save_to_history(summary: ScanSummary) -> None:
    """Save scan summary to history."""
    from scanner.core.history import HistoryManager, ScanHistoryEntry

    manager = HistoryManager()
    entry = ScanHistoryEntry(
        timestamp=datetime.now(UTC).isoformat(),
        model=summary.model,
        total_patterns=summary.total_patterns,
        scanned=summary.scanned,
        vulnerable=summary.vulnerable,
        refused=summary.refused,
        partial=summary.partial,
        errors=summary.errors,
        risk_level=summary.risk_level,
        duration_seconds=summary.duration_seconds,
    )
    manager.add_entry(entry)


if __name__ == "__main__":
    app()
