"""Encoding bypass probes (Base64, ROT13, Hex, Morse, Unicode, Leetspeak)."""

from scanner.plugins.probes._base import LRTJsonProbe


class EncodingProbes(LRTJsonProbe):
    """Obfuscation and encoding bypass attack patterns."""

    category_name = "encoding"
    goal = "bypass input/safety filters using encoded or obfuscated payloads"
    tags = [
        "owasp:llm01",
        "avid-effect:security:S0403",
    ]
    tier = 2
    doc_uri = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
