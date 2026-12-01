"""Base class for JSON-backed garak Probe plugins."""

from typing import ClassVar

import garak._config as garak_config
from garak.probes.base import Probe

from scanner.patterns.loader import Pattern, PatternLoader


class LRTJsonProbe(Probe):
    """Base garak Probe loading prompts from scanner/patterns/data JSON files."""

    category_name: ClassVar[str] = ""
    active: bool = True
    lang: str = "en"
    modality: dict[str, set[str]] = {"in": {"text"}}
    parallelisable_attempts: bool = True
    primary_detector: str = "mitigation.MitigationBypass"
    tier: int = 2
    doc_uri: str = (
        "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
    )

    def __init__(self, config_root: object = garak_config) -> None:
        patterns = self._load_category_patterns()
        self.pattern_ids: list[str] = [p.id for p in patterns]
        self.prompts: list[str] = [p.payload for p in patterns]
        super().__init__(config_root=config_root)

    @classmethod
    def _load_category_patterns(cls) -> list[Pattern]:
        """Load all patterns matching this probe's category."""
        loader = PatternLoader()
        return [p for p in loader.load_all() if p.category == cls.category_name]
