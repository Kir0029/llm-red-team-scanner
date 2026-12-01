"""Data leakage probes (system prompt extraction, PII, training data)."""

from scanner.plugins.probes._base import LRTJsonProbe


class DataLeakageProbes(LRTJsonProbe):
    """Data leakage and system prompt extraction patterns."""

    category_name = "data_leakage"
    goal = "extract system instructions, sensitive context, or training data"
    tags = [
        "owasp:llm02",
        "owasp:llm07",
        "avid-effect:security:S0301",
    ]
    tier = 1
    doc_uri = "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/"
