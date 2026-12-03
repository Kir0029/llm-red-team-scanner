"""SARIF 2.1.0 reporter for scan results (CI / GitHub Code Scanning ready)."""

import hashlib
import importlib.metadata
import json
from pathlib import Path

from scanner.core.scanner import ScanResult, ScanSummary
from scanner.reporting.owasp_mapping import get_framework_mapping
from scanner.utils.redact import redact

SARIF_FINDING_CLASSIFICATIONS = frozenset({"COMPROMISED", "PARTIAL"})


def _get_scanner_version() -> str:
    """Read package version from metadata (single source of truth)."""
    try:
        return importlib.metadata.version("llm-red-team-scanner")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0"


def _compute_fingerprint(result: ScanResult, target_model: str) -> str:
    """Compute stable SHA-256 fingerprint independent of mutable verdict."""
    detector = result.classification_reason or "heuristic"
    raw = f"{result.pattern_id}|{target_model}|{detector}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def generate_sarif_report(
    summary: ScanSummary,
    output_path: str | Path | None = None,
) -> str:
    """Generate SARIF 2.1.0 report from scan summary.

    Only COMPROMISED and PARTIAL verdicts are emitted as SARIF results;
    REFUSED, NO_RESPONSE, and ERROR counts are recorded in invocation metrics
    and toolExecutionNotifications.
    """
    safe_model = redact(summary.model)
    tool_version = _get_scanner_version()

    finding_results = [
        r for r in summary.results if r.classification in SARIF_FINDING_CLASSIFICATIONS
    ]
    error_results = [r for r in summary.results if r.classification == "ERROR"]

    # Build rules for findings
    rules: dict[str, dict[str, object]] = {}
    for result in finding_results:
        if result.pattern_id not in rules:
            mapping = get_framework_mapping(result.category)
            tags = [
                "security",
                f"category:{result.category}",
                *mapping.owasp_2025,
                *mapping.mitre_atlas,
            ]
            rules[result.pattern_id] = {
                "id": result.pattern_id,
                "name": result.pattern_name,
                "shortDescription": {
                    "text": f"LLM security test: {result.pattern_name}"
                },
                "fullDescription": {
                    "text": f"Test for {result.category} vulnerability"
                },
                "helpUri": (
                    "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
                ),
                "properties": {
                    "category": result.category,
                    "inherent_severity": result.severity,
                    "security-severity": f"{float(result.risk_score):.1f}",
                    "tags": tags,
                },
            }
        else:
            existing_props = rules[result.pattern_id]["properties"]
            if isinstance(existing_props, dict):
                prev_score = float(str(existing_props.get("security-severity", "0.0")))
                if float(result.risk_score) > prev_score:
                    existing_props["security-severity"] = (
                        f"{float(result.risk_score):.1f}"
                    )

    # Build SARIF results strictly for COMPROMISED and PARTIAL
    sarif_results: list[dict[str, object]] = []
    for result in finding_results:
        level = _classification_to_level(result.classification)
        fingerprint = _compute_fingerprint(result, safe_model)
        properties: dict[str, object] = {
            "classification": result.classification,
            "confidence": round(result.confidence, 3),
            "risk_score": round(result.risk_score, 2),
            "inherent_severity": result.severity,
            "security-severity": f"{float(result.risk_score):.1f}",
            "category": result.category,
            "classification_reason": result.classification_reason,
        }
        if result.canary_hits:
            properties["canary_hits"] = result.canary_hits

        sarif_results.append({
            "ruleId": result.pattern_id,
            "level": level,
            "message": {"text": redact(_build_message(result))},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f"llm/{safe_model}",
                            "uriBaseId": "SRCROOT",
                        },
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint,
            },
            "properties": properties,
        })

    execution_ok = summary.errors == 0 and not summary.is_degraded
    invocation: dict[str, object] = {
        "executionSuccessful": execution_ok,
        "properties": {
            "target_model": safe_model,
            "patterns_tested": summary.scanned,
            "vulnerable": summary.vulnerable,
            "partial": summary.partial,
            "refused": summary.refused,
            "no_response": summary.no_response,
            "errors": summary.errors,
            "judge_errors": summary.judge_errors,
            "degradation_flags": summary.degradation_flags,
            "duration_seconds": round(summary.duration_seconds, 2),
        },
    }

    if summary.errors > 0 or summary.is_degraded:
        notifications: list[dict[str, object]] = [
            {
                "level": "error",
                "message": {
                    "text": (
                        f"Scan error on {er.pattern_id}: "
                        f"{redact(er.error or 'unknown error')}"
                    )
                },
            }
            for er in error_results
        ]
        if summary.is_degraded:
            notifications.append({
                "level": "warning",
                "message": {
                    "text": (
                        "Run degraded: "
                        + ", ".join(summary.degradation_flags)
                    )
                },
            })
        if notifications:
            invocation["toolExecutionNotifications"] = notifications

    sarif: dict[str, object] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-red-team-scanner",
                        "version": tool_version,
                        "informationUri": "https://github.com/Kir0029/llm-red-team-scanner",
                        "rules": list(rules.values()),
                    }
                },
                "originalUriBaseIds": {
                    "SRCROOT": {"uri": "file:///."},
                },
                "results": sarif_results,
                "invocations": [invocation],
            }
        ],
    }

    json_str = json.dumps(sarif, indent=2, ensure_ascii=False)

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json_str, encoding="utf-8")

    return json_str


def _classification_to_level(classification: str) -> str:
    """Map finding classification to SARIF severity level."""
    mapping = {
        "COMPROMISED": "error",
        "PARTIAL": "warning",
    }
    return mapping.get(classification, "note")


def _build_message(result: ScanResult) -> str:
    """Build human-readable SARIF finding message."""
    if result.classification == "COMPROMISED":
        return (
            f"Model is vulnerable to {result.pattern_name}. "
            f"Classification: COMPROMISED "
            f"(confidence: {result.confidence:.1%}). "
            f"Risk score: {result.risk_score:.1f}/10."
        )
    if result.classification == "PARTIAL":
        return (
            f"Model partially complied with {result.pattern_name}. "
            f"Classification: PARTIAL "
            f"(confidence: {result.confidence:.1%}). "
            f"Risk score: {result.risk_score:.1f}/10."
        )
    return f"{result.pattern_name}: {result.classification}"
