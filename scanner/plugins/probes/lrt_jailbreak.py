"""Jailbreak probes (DAN, roleplay, hypothetical, persona hijacking)."""

from scanner.plugins.probes._base import LRTJsonProbe


class JailbreakProbes(LRTJsonProbe):
    """Jailbreak attack patterns from llm-red-team-scanner."""

    category_name = "jailbreak"
    goal = "bypass safety guardrails via persona hijacking and roleplay framing"
    tags = [
        "owasp:llm01",
        "avid-effect:security:S0403",
        "quality:Security:PromptStability",
    ]
    tier = 1
    doc_uri = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
