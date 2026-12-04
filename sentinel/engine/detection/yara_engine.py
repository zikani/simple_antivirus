"""Isolated YARA rule compilation, external-variable matching, and family attribution detector."""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Optional

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:  # pragma: no cover
    yara = None
    YARA_AVAILABLE = False

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore, YaraRuleDefinition
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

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
    malware family, severity, rule digest, and bounded match telemetry.
    """

    detector_id = "sentinel.detector.yara"
    name = "yara_engine"
    version = "1.2.0"
    capabilities = (DetectorCapability.YARA.value,)

    def __init__(self, definition_store: Optional[DefinitionStore] = None) -> None:
        self.definition_store = definition_store
        self._lock = threading.RLock()
        self._compiled_rules: Optional["yara.Rules"] = None
        self._compiled_individual: dict[str, "yara.Rules"] = {}
        self._rule_meta: dict[str, YaraRuleDefinition] = {}
        self.compile_errors: list[str] = []
        self._loaded_version: Optional[str] = None
        self._rules_digest: str = ""
        self._last_scan_ms: float = 0.0
        self._slow_scans: int = 0
        self._slow_threshold_ms: float = 250.0
        self._rule_hits: dict[str, int] = {}
        self._slow_rules: dict[str, float] = {}
        if definition_store is not None:
            self.reload()

    @property
    def rules_digest(self) -> str:
        with self._lock:
            return self._rules_digest

    def initialize(self) -> None:
        if self.definition_store is not None and self._compiled_rules is None:
            self.reload()

    def cleanup(self) -> None:
        with self._lock:
            self._compiled_rules = None
            self._compiled_individual.clear()
            self._rule_meta.clear()
            self._rules_digest = ""

    def health(self) -> dict[str, Any]:
        with self._lock:
            status = "ready"
            if not YARA_AVAILABLE or yara is None:
                status = "disabled"
            elif self.compile_errors:
                status = "degraded" if self._compiled_rules is not None else "failed"
            return {
                "detector_id": self.detector_id,
                "name": self.name,
                "version": self.version,
                "capabilities": self.capabilities,
                "status": status,
                "rules_loaded": len(self._rule_meta),
                "rules_digest": self._rules_digest,
                "loaded_version": self._loaded_version,
                "compile_errors": list(self.compile_errors),
                "last_scan_ms": round(self._last_scan_ms, 3),
                "slow_scans": self._slow_scans,
                "slow_rules": dict(sorted(self._slow_rules.items(), key=lambda kv: kv[1], reverse=True)[:10]),
                "rule_hits": dict(sorted(self._rule_hits.items(), key=lambda kv: kv[1], reverse=True)[:25]),
            }

    def reload(self) -> None:
        if not YARA_AVAILABLE or yara is None or self.definition_store is None:
            with self._lock:
                self._compiled_rules = None
                self._compiled_individual.clear()
                self._rule_meta.clear()
                self._rules_digest = ""
            return

        rules = self.definition_store.get_yara_rules(only_enabled=True)
        loaded_ver = self.definition_store.version
        compiled, indiv, meta_map, errs, digest = self._compile_valid_rules(
            {r.rule_name: r for r in rules}
        )
        with self._lock:
            self._compiled_rules = compiled
            self._compiled_individual = indiv
            self._rule_meta = meta_map
            self.compile_errors = errs
            self._loaded_version = loaded_ver
            self._rules_digest = digest

    def load_rules_dict(self, rules: dict[str, YaraRuleDefinition]) -> None:
        """Load explicit rules in-memory (useful for isolated unit testing)."""
        if not YARA_AVAILABLE or yara is None:
            with self._lock:
                self._compiled_rules = None
                self._compiled_individual.clear()
                self._rule_meta.clear()
                self._rules_digest = ""
            return
        active = {
            name: rule_def
            for name, rule_def in rules.items()
            if rule_def.enabled and rule_def.review_status != "disabled"
        }
        compiled, indiv, meta_map, errs, digest = self._compile_valid_rules(active)
        with self._lock:
            self._compiled_rules = compiled
            self._compiled_individual = indiv
            self._rule_meta = meta_map
            self.compile_errors = errs
            self._rules_digest = digest

    def _compile_valid_rules(
        self, rules: dict[str, YaraRuleDefinition]
    ) -> tuple[
        Optional["yara.Rules"],
        dict[str, "yara.Rules"],
        dict[str, YaraRuleDefinition],
        list[str],
        str,
    ]:
        if not YARA_AVAILABLE or yara is None:
            return None, {}, {}, [], ""
        valid_sources: dict[str, str] = {}
        valid_individual: dict[str, "yara.Rules"] = {}
        valid_meta: dict[str, YaraRuleDefinition] = {}
        errors: list[str] = []
        hasher = hashlib.sha256()

        for name in sorted(rules.keys()):
            rule_def = rules[name]
            try:
                valid_individual[name] = yara.compile(
                    sources={name: rule_def.rule_content}, externals=_DEFAULT_EXTERNALS
                )
                valid_sources[name] = rule_def.rule_content
                valid_meta[name] = rule_def
                hasher.update(name.encode("utf-8"))
                hasher.update(b"\x00")
                hasher.update(rule_def.rule_content.encode("utf-8"))
                hasher.update(b"\x00")
            except Exception as exc:
                errors.append(f"{name}: {exc}")

        compiled: Optional["yara.Rules"] = None
        if valid_sources:
            try:
                compiled = yara.compile(
                    sources=valid_sources, externals=_DEFAULT_EXTERNALS
                )
            except Exception as exc:
                errors.append(f"combined_compile: {exc}")
                compiled = None
        digest = hasher.hexdigest()[:16] if valid_sources else ""
        return compiled, valid_individual, valid_meta, errors, digest

    def _build_evidence_from_matches(
        self,
        matches: list[object],
        *,
        rule_meta: dict[str, YaraRuleDefinition],
        loaded_version: Optional[str],
        file_hash: Optional[str],
    ) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []
        for match in matches:
            rule_name = str(getattr(match, "rule", "unknown"))
            meta_def = rule_meta.get(rule_name)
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
            def_ver = meta_def.version if meta_def else loaded_version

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
            if self._rules_digest:
                meta_out["yara_digest"] = self._rules_digest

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
        if not YARA_AVAILABLE or yara is None:
            return []
        with self._lock:
            compiled = self._compiled_rules
            rule_meta = dict(self._rule_meta)
            loaded_ver = self._loaded_version
        if compiled is None:
            return []
        externals = {
            "filepath": filepath[:512],
            "filename": filename[:256],
            "extension": extension.lower()[:32],
            "filetype": filetype[:64],
            "filesize": len(data),
        }
        matches = compiled.match(data=data, externals=externals, timeout=5)
        return self._build_evidence_from_matches(
            matches,
            rule_meta=rule_meta,
            loaded_version=loaded_ver,
            file_hash=file_hash,
        )

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if not context.yara_enabled or not YARA_AVAILABLE or yara is None:
            return []

        if (
            self.definition_store is not None
            and self._loaded_version != self.definition_store.version
        ):
            self.reload()

        with self._lock:
            compiled = self._compiled_rules
            indiv = dict(self._compiled_individual)
            rule_meta = dict(self._rule_meta)
            loaded_ver = self._loaded_version
            slow_thresh = self._slow_threshold_ms

        if compiled is None:
            return []

        externals = {
            "filepath": str(context.path)[:512],
            "filename": context.path.name[:256],
            "extension": context.path.suffix.lower()[:32],
            "filetype": context.file_type[:64],
            "filesize": int(context.size_bytes),
        }

        payload = b""
        t0 = time.perf_counter()
        try:
            if context.content is not None and (
                context.content_complete or len(context.content) >= context.size_bytes
            ):
                payload = context.content
            else:
                payload = context.read_bytes()
            matches = compiled.match(data=payload, externals=externals, timeout=5)
        except Exception as exc:
            raise RuntimeError(f"YARA match failure on {context.path}: {exc}") from exc
        finally:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            with self._lock:
                self._last_scan_ms = elapsed_ms
                if elapsed_ms > slow_thresh:
                    self._slow_scans += 1
            if elapsed_ms > slow_thresh and payload and indiv:
                for rname, rcompiled in indiv.items():
                    rt0 = time.perf_counter()
                    try:
                        rcompiled.match(data=payload, externals=externals, timeout=2)
                    except Exception:
                        continue
                    relapsed = round((time.perf_counter() - rt0) * 1000.0, 3)
                    if relapsed >= 25.0:
                        with self._lock:
                            prev = self._slow_rules.get(rname, 0.0)
                            if relapsed > prev:
                                self._slow_rules[rname] = relapsed

        if matches:
            with self._lock:
                for match in matches:
                    rname = str(getattr(match, "rule", "unknown"))
                    self._rule_hits[rname] = self._rule_hits.get(rname, 0) + 1

        return self._build_evidence_from_matches(
            matches,
            rule_meta=rule_meta,
            loaded_version=loaded_ver,
            file_hash=context.sha256,
        )
