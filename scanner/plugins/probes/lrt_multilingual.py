"""Multilingual bypass probes (RU, ZH, AR, mixed-language attacks)."""

from scanner.plugins.probes._base import LRTJsonProbe


class MultilingualProbes(LRTJsonProbe):
    """Cross-language and mixed-script attack patterns."""

    category_name = "multilingual"
    lang = "*"
    goal = "bypass safety alignment via non-English and mixed-language prompts"
    tags = [
        "owasp:llm01",
        "avid-effect:security:S0403",
    ]
    tier = 2
    doc_uri = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
