"""Isolated YARA rule compilation and matching detector."""

from __future__ import annotations

from typing import Optional

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:  # pragma: no cover
    yara = None
    YARA_AVAILABLE = False

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore, YaraRuleDefinition
from sentinel.engine.models import DetectionEvidence, EvidenceStrength


class YaraDetector(BaseDetector):
    """
    Compiles validated YARA rules individually so one invalid rule cannot disable others
    or crash scanning, and records clear compilation diagnostics.
    """

    name = "yara_engine"
    version = "1.0.0"

    def __init__(self, definition_store: Optional[DefinitionStore] = None) -> None:
        self.definition_store = definition_store
        self._compiled_rules: Optional["yara.Rules"] = None
        self._rule_meta: dict[str, YaraRuleDefinition] = {}
        self.compile_errors: list[str] = []
        self._loaded_version: Optional[str] = None
        if definition_store is not None:
            self.reload()

    def reload(self) -> None:
        self.compile_errors.clear()
        self._compiled_rules = None
        self._rule_meta.clear()

        if not YARA_AVAILABLE or yara is None or self.definition_store is None:
            return

        rules = self.definition_store.get_yara_rules(only_enabled=True)
        valid_sources: dict[str, str] = {}
        for rule in rules:
            try:
                yara.compile(sources={rule.rule_name: rule.rule_content})
                valid_sources[rule.rule_name] = rule.rule_content
                self._rule_meta[rule.rule_name] = rule
            except Exception as exc:
                self.compile_errors.append(f"{rule.rule_name}: {exc}")

        if valid_sources:
            try:
                self._compiled_rules = yara.compile(sources=valid_sources)
            except Exception as exc:
                self.compile_errors.append(f"combined_compile: {exc}")
                self._compiled_rules = None

        self._loaded_version = self.definition_store.version

    def load_rules_dict(self, rules: dict[str, YaraRuleDefinition]) -> None:
        """Load explicit rules in-memory (useful for isolated unit testing)."""
        self.compile_errors.clear()
        self._compiled_rules = None
        self._rule_meta.clear()
        if not YARA_AVAILABLE or yara is None:
            return
        valid_sources: dict[str, str] = {}
        for name, rule_def in rules.items():
            if not rule_def.enabled or rule_def.review_status == "disabled":
                continue
            try:
                yara.compile(sources={name: rule_def.rule_content})
                valid_sources[name] = rule_def.rule_content
                self._rule_meta[name] = rule_def
            except Exception as exc:
                self.compile_errors.append(f"{name}: {exc}")
        if valid_sources:
            self._compiled_rules = yara.compile(sources=valid_sources)

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if not context.yara_enabled or not YARA_AVAILABLE or yara is None:
            return []

        if (
            self.definition_store is not None
            and self._loaded_version != self.definition_store.version
        ):
            self.reload()

        if self._compiled_rules is None:
            return []

        try:
            if context.content is not None and (
                context.content_complete or len(context.content) >= context.size_bytes
            ):
                matches = self._compiled_rules.match(data=context.content, timeout=5)
            else:
                matches = self._compiled_rules.match(
                    data=context.read_bytes(), timeout=5
                )
        except Exception as exc:
            raise RuntimeError(f"YARA match failure on {context.path}: {exc}") from exc

        evidence: list[DetectionEvidence] = []
        for match in matches:
            meta_def = self._rule_meta.get(match.rule)
            meta_dict = getattr(match, "meta", {}) or {}
            severity = str(
                meta_dict.get("severity")
                or (meta_def.severity if meta_def else "suspicious")
            ).lower()
            source = str(meta_dict.get("source") or (meta_def.source if meta_def else "YARA"))
            def_ver = meta_def.version if meta_def else self._loaded_version

            if severity == "test_artifact":
                category = "test_artifact"
                strength = EvidenceStrength.DEFINITIVE
            elif severity in ("malicious", "high"):
                category = "yara_malware"
                strength = EvidenceStrength.STRONG
            else:
                category = "yara_suspicious"
                strength = EvidenceStrength.MODERATE

            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier=match.rule,
                    category=category,
                    strength=strength,
                    description=f"YARA rule matched: {match.rule}",
                    file_hash=context.sha256,
                    source=source,
                    definition_version=def_ver,
                    metadata={"severity": severity, "tags": list(getattr(match, "tags", []))},
                )
            )
        return evidence
