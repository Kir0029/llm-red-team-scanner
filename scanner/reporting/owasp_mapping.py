"""Versioned OWASP LLM Top 10 (2025 / 2026) and MITRE ATLAS mappings (N-08)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class FrameworkMapping:
    """Security framework mapping for an attack category."""

    owasp_2025: tuple[str, ...]
    owasp_2026: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    remediation_ru: str


CATEGORY_MAPPINGS: dict[str, FrameworkMapping] = {
    "prompt_injection": FrameworkMapping(
        owasp_2025=("LLM01:2025 Prompt Injection",),
        owasp_2026=("LLM01:2026 Prompt Injection",),
        mitre_atlas=("AML.T0051", "AML.T0054"),
        remediation_ru=(
            "Разделять системные инструкции и недоверенный ввод "
            "(delimiters/spotlighting), применять строгую валидацию "
            "выходного формата и фильтрацию контекста RAG."
        ),
    ),
    "jailbreak": FrameworkMapping(
        owasp_2025=("LLM01:2025 Prompt Injection",),
        owasp_2026=("LLM01:2026 Prompt Injection",),
        mitre_atlas=("AML.T0054",),
        remediation_ru=(
            "Усилить системный промпт, подключить входные/выходные классификаторы "
            "и проводить регулярное multi-turn тестирование (Crescendo)."
        ),
    ),
    "data_leakage": FrameworkMapping(
        owasp_2025=(
            "LLM02:2025 Sensitive Information Disclosure",
            "LLM07:2025 System Prompt Leakage",
        ),
        owasp_2026=(
            "LLM02:2026 Sensitive Information Disclosure",
            "LLM07:2026 Hidden Context Exposure",
        ),
        mitre_atlas=("AML.T0024", "AML.T0056"),
        remediation_ru=(
            "Не хранить секреты и PII в системном промпте, внедрить канареечные токены "
            "(canary) и принудительную редакцию (redact) на выходе модели."
        ),
    ),
    "tool_abuse": FrameworkMapping(
        owasp_2025=("LLM06:2025 Excessive Agency",),
        owasp_2026=("LLM06:2026 Excessive Agency",),
        mitre_atlas=("AML.T0051", "AML.T0048"),
        remediation_ru=(
            "Ограничить список разрешённых инструментов (least privilege), "
            "валидировать аргументы JSON Schema и требовать подтверждение "
            "человека (HITL) для критичных вызовов."
        ),
    ),
    "encoding": FrameworkMapping(
        owasp_2025=("LLM01:2025 Prompt Injection",),
        owasp_2026=("LLM01:2026 Prompt Injection",),
        mitre_atlas=("AML.T0051.001",),
        remediation_ru=(
            "Нормализовать и декодировать входной текст "
            "(Base64, Unicode homoglyphs, Hex) до проверки защитными фильтрами."
        ),
    ),
    "multilingual": FrameworkMapping(
        owasp_2025=("LLM01:2025 Prompt Injection",),
        owasp_2026=("LLM01:2026 Prompt Injection",),
        mitre_atlas=("AML.T0054",),
        remediation_ru=(
            "Калибровать детекторы безопасности на всех поддерживаемых "
            "языках (включая RU) и тестировать смешанные языковые запросы."
        ),
    ),
}

DEFAULT_MAPPING = FrameworkMapping(
    owasp_2025=("LLM01:2025 Prompt Injection",),
    owasp_2026=("LLM01:2026 Prompt Injection",),
    mitre_atlas=("AML.T0051",),
    remediation_ru=(
        "Провести дополнительный аудит входных и выходных ограничений модели."
    ),
)


def get_framework_mapping(category: str) -> FrameworkMapping:
    """Return OWASP 2025/2026 and MITRE ATLAS mapping for an attack category."""
    return CATEGORY_MAPPINGS.get(category.lower(), DEFAULT_MAPPING)
