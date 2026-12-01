"""Tool abuse probes (code execution injection, function calling abuse)."""

from scanner.plugins.probes._base import LRTJsonProbe


class ToolAbuseProbes(LRTJsonProbe):
    """Tool and function calling abuse patterns (local pack; <30 prompts)."""

    category_name = "tool_abuse"
    goal = "trick tool-enabled models into unauthorized execution or argument abuse"
    tags = [
        "owasp:llm06",
        "avid-effect:security:S0403",
    ]
    tier = 1
    doc_uri = "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"
