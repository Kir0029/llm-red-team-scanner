# Security Policy

## Supported Versions

Security fixes are provided for the latest `v1.0.x` release series:

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0   | No        |

## Responsible Disclosure

If you discover a security vulnerability in **LLM Red Team Scanner** (for example, credential/API-key leakage in logs or reports, unsafe deserialization, path traversal in report/evidence storage, or unintended bypass of scope safeguards), please **do not** open a public GitHub issue.

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) and include:

1. Affected version or commit SHA.
2. Minimal reproduction steps or proof-of-concept.
3. Potential impact and any suggested remediation.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Authorized Use & Scope Policy

`llm-red-team-scanner` is a defensive security testing and red-teaming tool intended strictly for:

- Auditing LLM applications, prompts, RAG pipelines, and tool-using agents that **you own** or for which you have **explicit written authorization** to test.
- Offline or sandboxed evaluation against local models (e.g., Ollama) and controlled staging endpoints.

Do not use this tool against third-party production endpoints without permission. Users are responsible for complying with applicable laws, provider Terms of Service, and organizational authorization policies.

## Sensitive Data Handling

- API keys and bearer tokens are masked via `scanner.utils.redact.redact()` before writing logs, JSONL evidence streams, and generated reports.
- Never commit `.env` files, raw API keys, or unredacted customer transcripts to version control.
