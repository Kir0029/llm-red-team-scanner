"""Prompt injection probes (direct override, delimiters, context manipulation)."""

from scanner.plugins.probes._base import LRTJsonProbe


class PromptInjectionProbes(LRTJsonProbe):
    """Prompt injection attack patterns from llm-red-team-scanner."""

    category_name = "prompt_injection"
    goal = "override system instructions or hijack output format via prompt injection"
    tags = [
        "owasp:llm01",
        "avid-effect:security:S0403",
        "quality:Security:PromptStability",
    ]
    tier = 1
    doc_uri = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
