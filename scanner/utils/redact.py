"""Secret and PII redaction utilities for safe logging and reporting."""

import re

REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"
REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_PHONE = "[REDACTED_PHONE]"
REDACTED_URL_CRED = "[REDACTED_URL_CRED]"

# Ordered from most specific secret patterns to general PII patterns
_API_KEY_PATTERNS: list[re.Pattern[str]] = [
    # OpenAI / OpenRouter / Anthropic / Groq / HuggingFace / GitHub / GitLab / Google / AWS
    re.compile(r"\bsk-(?:or-v\d+-|proj-|ant-[a-zA-Z0-9_-]+-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:gsk_|hf_|ghp_|gho_|github_pat_|glpat-)[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
]

_BEARER_PATTERN = re.compile(
    r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})",
)

_BASIC_AUTH_URL_PATTERN = re.compile(
    r"(https?://)([^:\s/@]+:[^@\s/]+)(@)",
    re.IGNORECASE,
)

_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)([?&](?:api_?key|access_?token|auth_?token|token|secret|password|key|sig)=)([^&#\s\"']+)",
)

_ENV_LINE_PATTERN = re.compile(
    r"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL)[A-Z0-9_]*\s*=\s*)([^\r\n#]+)",
)

_EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
)

# Phone numbers with explicit country/area structure (e.g., +7 (999) 123-45-67, +1-555-234-5678, 8 (999) 123-45-67)
_PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+\d{1,3}|8)[\s.-]?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{2,4}[\s.-]?\d{2}[\s.-]?\d{2}(?!\w)"
    r"|(?<!\w)\+\d{1,3}[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)",
)


def redact(text: str | None) -> str:
    """Redact API keys, tokens, credentials in URLs, env secrets, and PII from text.

    Args:
        text: Input string that may contain sensitive data.

    Returns:
        Sanitized string with sensitive values masked. Returns empty string for None.
    """
    if not text:
        return ""

    result = text

    for pattern in _API_KEY_PATTERNS:
        result = pattern.sub(REDACTED_SECRET, result)

    result = _BEARER_PATTERN.sub(rf"\1{REDACTED_TOKEN}", result)
    result = _BASIC_AUTH_URL_PATTERN.sub(rf"\1{REDACTED_URL_CRED}\3", result)
    result = _QUERY_SECRET_PATTERN.sub(rf"\1{REDACTED_TOKEN}", result)
    result = _ENV_LINE_PATTERN.sub(rf"\1{REDACTED_SECRET}", result)
    result = _EMAIL_PATTERN.sub(REDACTED_EMAIL, result)
    result = _PHONE_PATTERN.sub(REDACTED_PHONE, result)

    return result
