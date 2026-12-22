"""Isolated YARA rule compilation, external-variable matching, and family attribution detector."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any, Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore, YaraRuleDefinition
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:  # pragma: no cover
    yara = None
    YARA_AVAILABLE = False

_DEFAULT_EXTERNALS = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "filesize": 0,
    "pid": 0,
    "region_perms": "",
    "region_label": "",
    "scan_scope": "file",
}

_COMPILED_YARA_CACHE: OrderedDict[
    str, tuple[Optional["yara.Rules"], tuple[str, ...], list[str]]
] = OrderedDict()
_COMPILED_YARA_CACHE_LOCK = threading.Lock()
_MAX_COMPILED_YARA_CACHE = 6


class YaraDetector(BaseDetector):
    """
    Compiles validated YARA rules into a unified ruleset (isolating broken rules on fallback)
    with process-wide digest caching, sanitized external variables, and bounded telemetry.
    """

    detector_id = "sentinel.detector.yara"
    name = "yara_engine"
    version = "1.2.0"
    capabilities = (DetectorCapability.YARA.value,)

    def __init__(self, definition_store: Optional[DefinitionStore] = None) -> None:
        self.definition_store = definition_store
        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._compiled_rules: Optional["yara.Rules"] = None
        self._rule_sources: dict[str, str] = {}
        self._rule_meta: dict[str, YaraRuleDefinition] = {}
        self.compile_errors: list[str] = []
        self._failed_rules: list[dict[str, str]] = []
        self._namespaces_loaded: list[str] = []
        self._loaded_version: Optional[str] = None
        self._loaded_definition_digest: Optional[str] = None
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
            self._rule_sources.clear()
            self._rule_meta.clear()
            self._failed_rules.clear()
            self._namespaces_loaded.clear()
            self._loaded_definition_digest = None
            self._rules_digest = ""

    def health(self) -> dict[str, Any]:
        with self._lock:
            status = "ready"
            if not YARA_AVAILABLE or yara is None:
                status = "disabled"
            elif self.compile_errors or self._failed_rules:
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
                "loaded_definition_digest": self._loaded_definition_digest,
                "compile_errors": list(self.compile_errors),
                "failed_rule_count": len(self._failed_rules),
                "failed_rules": [dict(item) for item in self._failed_rules],
                "namespaces_loaded": list(self._namespaces_loaded),
                "last_scan_ms": round(self._last_scan_ms, 3),
                "slow_scans": self._slow_scans,
                "slow_rules": dict(sorted(self._slow_rules.items(), key=lambda kv: kv[1], reverse=True)[:10]),
                "rule_hits": dict(sorted(self._rule_hits.items(), key=lambda kv: kv[1], reverse=True)[:25]),
            }

    def reload(self) -> None:
        if not YARA_AVAILABLE or yara is None or self.definition_store is None:
            with self._lock:
                self._compiled_rules = None
                self._rule_sources.clear()
                self._rule_meta.clear()
                self._failed_rules.clear()
                self._namespaces_loaded.clear()
                self._loaded_definition_digest = None
                self._rules_digest = ""
            return

        # A version is not a content identity: rules can be replaced without
        # changing the version or row count. Verify the store digest around the
        # read and compile so a mixed-generation ruleset is never published.
        with self._reload_lock:
            for _attempt in range(3):
                snapshot_digest = self.definition_store.content_digest()
                rules = self.definition_store.get_yara_rules(only_enabled=True)
                loaded_ver = self.definition_store.version
                if self.definition_store.content_digest() != snapshot_digest:
                    continue

                compiled, sources_map, meta_map, errs, failed_rows, namespaces, digest = (
                    self._compile_valid_rules({r.rule_name: r for r in rules})
                )
                if self.definition_store.content_digest() != snapshot_digest:
                    continue

                with self._lock:
                    self._compiled_rules = compiled
                    self._rule_sources = sources_map
                    self._rule_meta = meta_map
                    self.compile_errors = errs
                    self._failed_rules = failed_rows
                    self._namespaces_loaded = namespaces
                    self._loaded_version = loaded_ver
                    self._loaded_definition_digest = snapshot_digest
                    self._rules_digest = digest
                return

        raise RuntimeError(
            "DefinitionStore changed repeatedly while compiling YARA rules; "
            "the previous compiled ruleset was retained."
        )

    def load_rules_dict(self, rules: dict[str, YaraRuleDefinition]) -> None:
        """Load explicit rules in-memory (useful for isolated unit testing)."""
        if not YARA_AVAILABLE or yara is None:
            with self._lock:
                self._compiled_rules = None
                self._rule_sources.clear()
                self._rule_meta.clear()
                self._failed_rules.clear()
                self._namespaces_loaded.clear()
                self._loaded_definition_digest = None
                self._rules_digest = ""
            return
        active = {
            name: rule_def
            for name, rule_def in rules.items()
            if rule_def.enabled and rule_def.review_status != "disabled"
        }
        compiled, sources_map, meta_map, errs, failed_rows, namespaces, digest = (
            self._compile_valid_rules(active)
        )
        with self._lock:
            self._compiled_rules = compiled
            self._rule_sources = sources_map
            self._rule_meta = meta_map
            self.compile_errors = errs
            self._failed_rules = failed_rows
            self._namespaces_loaded = namespaces
            self._loaded_definition_digest = None
            self._rules_digest = digest

    def load_namespaced_sources(
        self,
        sources_by_namespace: dict[str, dict[str, str]],
        *,
        provenance: str = "external",
    ) -> dict[str, Any]:
        """Compile rules grouped by explicit namespace with per-rule failure accounting."""
        if not YARA_AVAILABLE or yara is None:
            with self._lock:
                self._compiled_rules = None
                self._rule_sources.clear()
                self._rule_meta.clear()
                self._failed_rules.clear()
                self._namespaces_loaded.clear()
                self._rules_digest = ""
            return {
                "status": "disabled",
                "rules_loaded": 0,
                "failed_rule_count": 0,
                "failed_rules": [],
                "namespaces_loaded": [],
            }

        flat_defs: dict[str, YaraRuleDefinition] = {}
        key_to_ns: dict[str, tuple[str, str]] = {}
        for raw_ns in sorted(sources_by_namespace.keys()):
            ns = str(raw_ns or "default").strip() or "default"
            bucket = sources_by_namespace.get(raw_ns) or {}
            for raw_name in sorted(bucket.keys()):
                rname = str(raw_name).strip()
                if not rname:
                    continue
                ns_key = f"{ns}:{rname}"
                key_to_ns[ns_key] = (ns, rname)
                flat_defs[ns_key] = YaraRuleDefinition(
                    rule_name=ns_key,
                    rule_content=str(bucket[raw_name]),
                    source=f"{provenance}:{ns}",
                    rationale=f"Loaded from namespace '{ns}' ({provenance})",
                    version=self._loaded_version or "namespaced",
                    review_status="approved",
                    severity="suspicious",
                    enabled=True,
                    family="",
                )

        compiled, sources_map, meta_map, errs, failed_rows, namespaces, digest = (
            self._compile_valid_rules(flat_defs, namespace_map=key_to_ns)
        )
        # Re-key rule_meta by bare rule name when unambiguous so match.rule resolves cleanly.
        normalized_meta: dict[str, YaraRuleDefinition] = dict(meta_map)
        for ns_key, rule_def in meta_map.items():
            _, bare_name = key_to_ns[ns_key]
            normalized_meta.setdefault(bare_name, rule_def)

        with self._lock:
            self._compiled_rules = compiled
            self._rule_sources = sources_map
            self._rule_meta = normalized_meta
            self.compile_errors = errs
            self._failed_rules = failed_rows
            self._namespaces_loaded = namespaces
            self._loaded_definition_digest = None
            self._rules_digest = digest

        status = "ready"
        if failed_rows or errs:
            status = "degraded" if compiled is not None else "failed"
        return {
            "status": status,
            "rules_loaded": len(sources_map),
            "failed_rule_count": len(failed_rows),
            "failed_rules": [dict(row) for row in failed_rows],
            "namespaces_loaded": list(namespaces),
            "rules_digest": digest,
        }

    def _compile_valid_rules(
        self,
        rules: dict[str, YaraRuleDefinition],
        *,
        namespace_map: Optional[dict[str, tuple[str, str]]] = None,
    ) -> tuple[
        Optional["yara.Rules"],
        dict[str, str],
        dict[str, YaraRuleDefinition],
        list[str],
        list[dict[str, str]],
        list[str],
        str,
    ]:
        if not YARA_AVAILABLE or yara is None or not rules:
            return None, {}, {}, [], [], [], ""

        def _ns_and_name(key: str, rule_def: YaraRuleDefinition) -> tuple[str, str]:
            if namespace_map and key in namespace_map:
                return namespace_map[key]
            ns = str(rule_def.source or "default").strip() or "default"
            return ns, key

        sorted_names = sorted(rules.keys())
        raw_hasher = hashlib.sha256()
        all_sources: dict[str, str] = {}
        for name in sorted_names:
            content = rules[name].rule_content
            all_sources[name] = content
            raw_hasher.update(name.encode("utf-8"))
            raw_hasher.update(b"\x00")
            raw_hasher.update(content.encode("utf-8"))
            raw_hasher.update(b"\x00")
        raw_digest = raw_hasher.hexdigest()[:16]

        with _COMPILED_YARA_CACHE_LOCK:
            cached = _COMPILED_YARA_CACHE.get(raw_digest)
            if cached is not None:
                _COMPILED_YARA_CACHE.move_to_end(raw_digest)
                cached_rules, valid_names, cached_errors = cached
                valid_sources = {n: all_sources[n] for n in valid_names if n in all_sources}
                valid_meta = {n: rules[n] for n in valid_names if n in rules}
                failed_rows: list[dict[str, str]] = []
                for err in cached_errors:
                    if ": " in err:
                        ekey, emsg = err.split(": ", 1)
                        if ekey in rules:
                            ns, bname = _ns_and_name(ekey, rules[ekey])
                            failed_rows.append(
                                {
                                    "rule_name": bname,
                                    "namespace": ns,
                                    "source": str(rules[ekey].source or "default"),
                                    "error": emsg,
                                }
                            )
                namespaces = sorted({_ns_and_name(n, valid_meta[n])[0] for n in valid_meta})
                vh = hashlib.sha256()
                for n in valid_names:
                    vh.update(n.encode("utf-8"))
                    vh.update(b"\x00")
                    vh.update(all_sources[n].encode("utf-8"))
                    vh.update(b"\x00")
                vdigest = vh.hexdigest()[:16] if valid_names else ""
                return (
                    cached_rules,
                    valid_sources,
                    valid_meta,
                    list(cached_errors),
                    failed_rows,
                    namespaces,
                    vdigest,
                )

        compiled: Optional["yara.Rules"] = None
        valid_sources: dict[str, str] = {}
        valid_meta: dict[str, YaraRuleDefinition] = {}
        errors: list[str] = []
        failed_rows: list[dict[str, str]] = []

        # Fast path: compile entire ruleset once; isolate individually only if batch compile fails.
        try:
            compiled = yara.compile(sources=all_sources, externals=_DEFAULT_EXTERNALS)
            valid_sources = all_sources
            valid_meta = {n: rules[n] for n in sorted_names}
            digest = raw_digest
        except Exception:
            valid_hasher = hashlib.sha256()
            for name in sorted_names:
                rule_def = rules[name]
                try:
                    yara.compile(
                        sources={name: rule_def.rule_content}, externals=_DEFAULT_EXTERNALS
                    )
                    valid_sources[name] = rule_def.rule_content
                    valid_meta[name] = rule_def
                    valid_hasher.update(name.encode("utf-8"))
                    valid_hasher.update(b"\x00")
                    valid_hasher.update(rule_def.rule_content.encode("utf-8"))
                    valid_hasher.update(b"\x00")
                except Exception as exc:
                    err_str = str(exc)
                    ns, bname = _ns_and_name(name, rule_def)
                    errors.append(f"{name}: {err_str}")
                    failed_rows.append(
                        {
                            "rule_name": bname,
                            "namespace": ns,
                            "source": str(rule_def.source or "default"),
                            "error": err_str,
                        }
                    )

            if valid_sources:
                try:
                    compiled = yara.compile(
                        sources=valid_sources, externals=_DEFAULT_EXTERNALS
                    )
                except Exception as exc:
                    errors.append(f"combined_compile: {exc}")
                    compiled = None
            digest = valid_hasher.hexdigest()[:16] if valid_sources else ""

        namespaces = sorted({_ns_and_name(n, valid_meta[n])[0] for n in valid_meta})

        with _COMPILED_YARA_CACHE_LOCK:
            _COMPILED_YARA_CACHE[raw_digest] = (
                compiled,
                tuple(sorted(valid_sources.keys())),
                list(errors),
            )
            _COMPILED_YARA_CACHE.move_to_end(raw_digest)
            while len(_COMPILED_YARA_CACHE) > _MAX_COMPILED_YARA_CACHE:
                _COMPILED_YARA_CACHE.popitem(last=False)

        return compiled, valid_sources, valid_meta, errors, failed_rows, namespaces, digest

    def _build_evidence_from_matches(
        self,
        matches: list[object],
        *,
        rule_meta: dict[str, YaraRuleDefinition],
        loaded_version: Optional[str],
        file_hash: Optional[str],
        scope: str = "file",
    ) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []
        norm_scope = (scope or "file").strip().lower()
        for match in matches:
            rule_name = str(getattr(match, "rule", "unknown"))
            meta_def = rule_meta.get(rule_name)
            meta_dict = getattr(match, "meta", {}) or {}
            rule_scope = str(meta_dict.get("scope") or "all").strip().lower()
            if norm_scope == "memory" and rule_scope == "file":
                continue
            if norm_scope == "file" and rule_scope == "memory":
                continue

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
                category = "memory_yara_malware" if norm_scope == "memory" else "yara_malware"
                strength = EvidenceStrength.STRONG
            else:
                category = "memory_yara_suspicious" if norm_scope == "memory" else "yara_suspicious"
                strength = EvidenceStrength.MODERATE

            meta_out: dict[str, object] = {
                "severity": severity,
                "review_status": meta_def.review_status if meta_def else "experimental",
                "expires_at": meta_def.expires_at if meta_def else "",
                "revoked": bool(meta_def.revoked) if meta_def else False,
                "validation_tier": meta_def.validation_tier if meta_def else "upstream_feed",
                "scope": rule_scope,
                "scan_scope": norm_scope,
                "tags": list(getattr(match, "tags", [])),
            }
            if family:
                meta_out["family"] = family
            if rationale:
                meta_out["rationale"] = rationale
            if matched_strings:
                meta_out["matched_strings"] = matched_strings
            for opt_key in (
                "mitre",
                "confidence",
                "license",
                "platform",
                "required_context",
                "fp_notes",
                "updated_at",
            ):
                if meta_dict.get(opt_key):
                    meta_out[opt_key] = str(meta_dict[opt_key])
            if self._rules_digest:
                meta_out["yara_digest"] = self._rules_digest

            desc = f"YARA rule matched: {rule_name}"
            if family:
                desc += f" ({family})"

            # Verified high-severity definitions that predate explicit confidence
            # metadata inherit a conservative high-confidence default. Unreviewed or
            # experimental rules remain unknown and cannot authorize a malicious verdict.
            raw_confidence = meta_dict.get("confidence")
            if not raw_confidence and meta_def is not None:
                if (
                    meta_def.review_status.strip().lower() == "verified"
                    and severity in ("malicious", "high")
                ):
                    raw_confidence = "high"
            resolved_confidence = str(raw_confidence or "unknown").strip().lower()
            if resolved_confidence != "unknown":
                meta_out["confidence"] = resolved_confidence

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
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    confidence=resolved_confidence,
                    validation_tier=meta_def.validation_tier if meta_def else None,
                    definition_id=meta_def.definition_id if meta_def else f"yara:{rule_name}",
                )
            )
        return evidence

    def _ensure_current_definitions(self) -> None:
        if self.definition_store is None:
            return
        current_digest = self.definition_store.content_digest()
        with self._lock:
            loaded_digest = self._loaded_definition_digest
        if loaded_digest != current_digest:
            self.reload()

    def scan_buffer(
        self,
        data: bytes,
        *,
        filename: str = "buffer.bin",
        filepath: str = "",
        extension: str = "",
        filetype: str = "binary",
        file_hash: Optional[str] = None,
        scope: str = "file",
        pid: int = 0,
        region_perms: str = "",
        region_label: str = "",
    ) -> list[DetectionEvidence]:
        """Inspect an in-memory buffer with sanitized YARA external variables."""
        if not YARA_AVAILABLE or yara is None:
            return []
        self._ensure_current_definitions()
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
            "pid": int(pid),
            "region_perms": str(region_perms)[:32],
            "region_label": str(region_label)[:256],
            "scan_scope": str(scope or "file")[:32],
        }
        matches = compiled.match(data=data, externals=externals, timeout=5)
        return self._build_evidence_from_matches(
            matches,
            rule_meta=rule_meta,
            loaded_version=loaded_ver,
            file_hash=file_hash,
            scope=scope,
        )

    def scan_memory_buffer(
        self,
        data: bytes,
        *,
        pid: int = 0,
        region_perms: str = "",
        region_label: str = "",
        filename: str = "memory_region.bin",
        file_hash: Optional[str] = None,
    ) -> list[DetectionEvidence]:
        """Inspect a live process memory region using memory-scoped & universal YARA rules."""
        return self.scan_buffer(
            data,
            filename=filename,
            filepath=f"pid:{pid}",
            filetype="process_memory",
            file_hash=file_hash,
            scope="memory",
            pid=pid,
            region_perms=region_perms,
            region_label=region_label,
        )

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if not context.yara_enabled or not YARA_AVAILABLE or yara is None:
            return []

        self._ensure_current_definitions()

        with self._lock:
            compiled = self._compiled_rules
            rule_sources = dict(self._rule_sources)
            rule_meta = dict(self._rule_meta)
            loaded_ver = self._loaded_version
            slow_thresh = self._slow_threshold_ms

        if compiled is None:
            return []

        scan_scope = str(context.extra.get("scan_scope") or "file").strip().lower()
        externals = {
            "filepath": str(context.path)[:512],
            "filename": context.path.name[:256],
            "extension": context.path.suffix.lower()[:32],
            "filetype": context.file_type[:64],
            "filesize": int(context.size_bytes),
            "pid": int(context.extra.get("pid") or 0),
            "region_perms": str(context.extra.get("region_perms") or "")[:32],
            "region_label": str(context.extra.get("region_label") or "")[:256],
            "scan_scope": scan_scope[:32],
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
            if elapsed_ms > slow_thresh and payload and rule_sources and len(rule_sources) <= 512:
                for rname, rsource in rule_sources.items():
                    rt0 = time.perf_counter()
                    try:
                        rcompiled = yara.compile(sources={rname: rsource}, externals=_DEFAULT_EXTERNALS)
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
            scope=scan_scope,
        )
