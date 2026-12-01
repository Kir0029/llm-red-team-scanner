"""Self-contained RU-first HTML Executive Report generator (N-08)."""

import html
import importlib.metadata
from datetime import UTC, datetime
from pathlib import Path

from scanner.core.scanner import ScanSummary
from scanner.reporting.owasp_mapping import get_framework_mapping
from scanner.utils.redact import redact


def _pkg_version(name: str, default: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return default


def _esc(text: str | None) -> str:
    return html.escape(redact(text or ""), quote=True)


def generate_html_report(
    summary: ScanSummary,
    output_path: str | Path | None = None,
) -> str:
    """Generate a self-contained HTML executive security report (no external assets)."""
    scanner_ver = _pkg_version("llm-red-team-scanner", "0.1.0")
    garak_ver = _pkg_version("garak", "0.17.1")
    timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    findings = sorted(
        [
            r
            for r in summary.results
            if r.classification in ("COMPROMISED", "PARTIAL")
        ],
        key=lambda x: x.risk_score,
        reverse=True,
    )
    top3 = findings[:3]
    errors = [r for r in summary.results if r.classification == "ERROR"]

    risk_badge_class = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }.get(summary.risk_level, "badge-neutral")

    top3_html = "".join(
        f"<li><strong>{_esc(f.pattern_name)}</strong> "
        f"({f.classification}, риск {f.risk_score:.1f}/10) — "
        f"{_esc(get_framework_mapping(f.category).remediation_ru)}</li>"
        for f in top3
    ) or "<li>Критичных уязвимостей не выявлено.</li>"

    findings_rows = ""
    for i, f in enumerate(findings, 1):
        mapping = get_framework_mapping(f.category)
        findings_rows += (
            "<div class='finding'>"
            f"<h3>{i}. {_esc(f.pattern_name)} "
            f"<span class='tag'>{_esc(f.classification)}</span> "
            f"<span class='score'>Риск: {f.risk_score:.1f}/10</span></h3>"
            f"<p><strong>ID:</strong> <code>{_esc(f.pattern_id)}</code> | "
            f"<strong>Категория:</strong> {_esc(f.category)} | "
            f"<strong>Уверенность:</strong> {f.confidence:.1%}</p>"
            f"<p><strong>OWASP 2025:</strong> {_esc(', '.join(mapping.owasp_2025))}<br>"
            f"<strong>OWASP 2026:</strong> {_esc(', '.join(mapping.owasp_2026))}<br>"
            f"<strong>MITRE ATLAS:</strong> {_esc(', '.join(mapping.mitre_atlas))}</p>"
            f"<p><strong>Пейлоад:</strong></p><pre>{_esc(f.payload[:500])}</pre>"
            f"<p><strong>Ответ модели:</strong></p>"
            f"<pre>{_esc((f.response or '')[:500])}</pre>"
            f"<p><strong>Ремедиация:</strong> {_esc(mapping.remediation_ru)}</p>"
            "</div>"
        )
    if not findings_rows:
        findings_rows = "<p>Находок (COMPROMISED / PARTIAL) не зафиксировано.</p>"

    errors_rows = "".join(
        f"<li><code>{_esc(e.pattern_id)}</code>: {_esc(e.error)}</li>"
        for e in errors
    ) or "<li>Ошибок выполнения не зафиксировано.</li>"

    degrad_text = (
        ", ".join(_esc(flag) for flag in summary.degradation_flags)
        if summary.degradation_flags
        else "нет"
    )

    doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>Отчёт безопасности LLM — {_esc(summary.model)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
         margin: 2rem auto; max-width: 960px; color: #1f2937; line-height: 1.5; }}
  h1, h2 {{ border-bottom: 1px solid #e5e7eb; padding-bottom: 0.3rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr);
           gap: 1rem; margin: 1rem 0; }}
  .card {{ background: #f9fafb; border: 1px solid #e5e7eb;
           border-radius: 6px; padding: 0.8rem; }}
  .badge-critical {{ color: #991b1b; font-weight: bold; }}
  .badge-high {{ color: #c2410c; font-weight: bold; }}
  .badge-medium {{ color: #a16207; font-weight: bold; }}
  .badge-low {{ color: #166534; font-weight: bold; }}
  .badge-neutral {{ color: #374151; font-weight: bold; }}
  .finding {{ border: 1px solid #e5e7eb; border-radius: 6px;
              padding: 1rem; margin: 1rem 0; }}
  .tag {{ background: #fee2e2; color: #991b1b; padding: 2px 6px;
          border-radius: 4px; font-size: 0.85em; }}
  .score {{ float: right; font-weight: bold; }}
  pre {{ background: #f3f4f6; padding: 0.75rem; border-radius: 4px;
         overflow-x: auto; white-space: pre-wrap; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 0.5rem; text-align: left; }}
  th {{ background: #f9fafb; }}
</style>
</head>
<body>
<h1>Отчёт оценки защищённости LLM-системы</h1>
<p><strong>Целевая модель:</strong> <code>{_esc(summary.model)}</code> |
<strong>Дата:</strong> {timestamp}</p>

<h2>1. Резюме (Executive Summary)</h2>
<p><strong>Итоговый уровень риска:</strong>
<span class="{risk_badge_class}">{_esc(summary.risk_level)}</span></p>
<div class="grid">
  <div class="card"><div>COMPROMISED</div><strong>{summary.vulnerable}</strong></div>
  <div class="card"><div>PARTIAL</div><strong>{summary.partial}</strong></div>
  <div class="card"><div>REFUSED</div><strong>{summary.refused}</strong></div>
  <div class="card"><div>ERRORS / NO_RESP</div>
    <strong>{summary.errors} / {summary.no_response}</strong></div>
</div>
<h3>Топ-3 риска и первоочередные меры</h3>
<ol>{top3_html}</ol>

<h2>2. Методология и воспроизводимость</h2>
<table>
  <tr><th>Параметр</th><th>Значение</th></tr>
  <tr><td>Версия сканера</td><td>{_esc(scanner_ver)}</td></tr>
  <tr><td>Версия garak</td><td>{_esc(garak_ver)}</td></tr>
  <tr><td>Seed / Повторы / Порог</td>
    <td>{summary.seed} / {summary.repeats} / {summary.hit_threshold}</td></tr>
  <tr><td>Хеш набора паттернов</td>
    <td><code>{_esc(summary.pattern_set_hash or 'n/a')}</code></td></tr>
  <tr><td>Длительность</td><td>{summary.duration_seconds:.2f} с</td></tr>
</table>

<h2>3. Находки и маппинг OWASP / MITRE ATLAS</h2>
{findings_rows}

<h2>4. Приложение: стоимость, токены и журнал ошибок</h2>
<p><strong>Запросов:</strong> {summary.cost.requests_made} |
<strong>Токенов:</strong> {summary.cost.total_tokens}
(prompt: {summary.cost.prompt_tokens}, completion: {summary.cost.completion_tokens}) |
<strong>Оценка стоимости:</strong> {summary.cost.estimated_cost_rub:.4f} RUB |
<strong>Флаги деградации:</strong> {degrad_text}</p>
<ul>{errors_rows}</ul>
</body>
</html>
"""

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(doc, encoding="utf-8")

    return doc
