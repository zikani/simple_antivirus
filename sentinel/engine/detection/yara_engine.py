"""Isolated YARA rule compilation, external-variable matching, and family attribution detector."""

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

_DEFAULT_EXTERNALS = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "filesize": 0,
}


class YaraDetector(BaseDetector):
    """
    Compiles validated YARA rules individually so one invalid rule cannot disable others
    or crash scanning, injects sanitized file-context external variables, and propagates
    malware family, severity, and bounded match telemetry.
    """

    name = "yara_engine"
    version = "1.1.0"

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
        self._compile_valid_rules({r.rule_name: r for r in rules})
        self._loaded_version = self.definition_store.version

    def load_rules_dict(self, rules: dict[str, YaraRuleDefinition]) -> None:
        """Load explicit rules in-memory (useful for isolated unit testing)."""
        self.compile_errors.clear()
        self._compiled_rules = None
        self._rule_meta.clear()
        if not YARA_AVAILABLE or yara is None:
            return
        active = {
            name: rule_def
            for name, rule_def in rules.items()
            if rule_def.enabled and rule_def.review_status != "disabled"
        }
        self._compile_valid_rules(active)

    def _compile_valid_rules(self, rules: dict[str, YaraRuleDefinition]) -> None:
        if not YARA_AVAILABLE or yara is None:
            return
        valid_sources: dict[str, str] = {}
        for name, rule_def in rules.items():
            try:
                yara.compile(sources={name: rule_def.rule_content}, externals=_DEFAULT_EXTERNALS)
                valid_sources[name] = rule_def.rule_content
                self._rule_meta[name] = rule_def
            except Exception as exc:
                self.compile_errors.append(f"{name}: {exc}")

        if valid_sources:
            try:
                self._compiled_rules = yara.compile(
                    sources=valid_sources, externals=_DEFAULT_EXTERNALS
                )
            except Exception as exc:
                self.compile_errors.append(f"combined_compile: {exc}")
                self._compiled_rules = None

    def _build_evidence_from_matches(
        self,
        matches: list[object],
        *,
        file_hash: Optional[str],
    ) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []
        for match in matches:
            rule_name = str(getattr(match, "rule", "unknown"))
            meta_def = self._rule_meta.get(rule_name)
            meta_dict = getattr(match, "meta", {}) or {}
            severity = str(
                meta_dict.get("severity")
                or (meta_def.severity if meta_def else "suspicious")
            ).lower()
            source = str(meta_dict.get("source") or (meta_def.source if meta_def else "YARA"))
            family = str(
                meta_dict.get("family")
                or (meta_def.family if meta_def else "")
                or ""
            ).strip()
            rationale = str(meta_dict.get("rationale") or "").strip()
            def_ver = meta_def.version if meta_def else self._loaded_version

            # Bounded matched string identifiers/offsets (compatible across yara-python 4.x & 3.x)
            matched_strings: list[str] = []
            raw_strings = getattr(match, "strings", []) or []
            for item in raw_strings[:8]:
                ident = getattr(item, "identifier", None)
                if ident is not None:
                    matched_strings.append(str(ident))
                elif isinstance(item, tuple) and len(item) >= 2:
                    matched_strings.append(f"{item[1]}@{item[0]}")

            if severity == "test_artifact":
                category = "test_artifact"
                strength = EvidenceStrength.DEFINITIVE
            elif severity in ("malicious", "high"):
                category = "yara_malware"
                strength = EvidenceStrength.STRONG
            else:
                category = "yara_suspicious"
                strength = EvidenceStrength.MODERATE

            meta_out: dict[str, object] = {
                "severity": severity,
                "tags": list(getattr(match, "tags", [])),
            }
            if family:
                meta_out["family"] = family
            if rationale:
                meta_out["rationale"] = rationale
            if matched_strings:
                meta_out["matched_strings"] = matched_strings
            if meta_dict.get("mitre"):
                meta_out["mitre"] = str(meta_dict["mitre"])

            desc = f"YARA rule matched: {rule_name}"
            if family:
                desc += f" ({family})"

            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier=rule_name,
                    category=category,
                    strength=strength,
                    description=desc,
                    file_hash=file_hash,
                    source=source,
                    definition_version=def_ver,
                    metadata=meta_out,
                )
            )
        return evidence

    def scan_buffer(
        self,
        data: bytes,
        *,
        filename: str = "buffer.bin",
        filepath: str = "",
        extension: str = "",
        filetype: str = "binary",
        file_hash: Optional[str] = None,
    ) -> list[DetectionEvidence]:
        """Inspect an in-memory buffer with sanitized YARA external variables."""
        if not YARA_AVAILABLE or yara is None or self._compiled_rules is None:
            return []
        externals = {
            "filepath": filepath[:512],
            "filename": filename[:256],
            "extension": extension.lower()[:32],
            "filetype": filetype[:64],
            "filesize": len(data),
        }
        matches = self._compiled_rules.match(data=data, externals=externals, timeout=5)
        return self._build_evidence_from_matches(matches, file_hash=file_hash)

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

        externals = {
            "filepath": str(context.path)[:512],
            "filename": context.path.name[:256],
            "extension": context.path.suffix.lower()[:32],
            "filetype": context.file_type[:64],
            "filesize": int(context.size_bytes),
        }

        try:
            if context.content is not None and (
                context.content_complete or len(context.content) >= context.size_bytes
            ):
                matches = self._compiled_rules.match(
                    data=context.content, externals=externals, timeout=5
                )
            else:
                matches = self._compiled_rules.match(
                    data=context.read_bytes(), externals=externals, timeout=5
                )
        except Exception as exc:
            raise RuntimeError(f"YARA match failure on {context.path}: {exc}") from exc

        return self._build_evidence_from_matches(matches, file_hash=context.sha256)
