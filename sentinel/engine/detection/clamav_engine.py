"""ClamAV-compatible signature detector evaluating .hdb/.hsb hashes and .ndb/.ldb hex/logical rules."""

from __future__ import annotations

import hashlib
import re
import threading
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.clamav_importer import (
    ClamAVSignatureImporter,
    ClamAVSignatureSet,
    parse_clamav_ldb_lines,
    parse_clamav_ndb_lines,
)
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

# Built-in ClamAV-compatible .ndb/.ldb signatures augmenting YARA/hash inspection cleanly
_BUILTIN_CLAMAV_NDB = (
    # Script & shell payload markers in hex form matching ClamAV structural idioms
    "ClamAV.Sentinel.PS_EncodedExec:0:*:706f7765727368656c6c*2d656e636f646564636f6d6d616e64",
    "ClamAV.Sentinel.HTA_WScript_Exec:0:*:3c6874613a6170706c69636174696f6e*575363726970742e5368656c6c",
    "ClamAV.Sentinel.ELF_UPX_MemExec:2:*:7f454c46*55505821*2f6465762f73686d2f",
)
_BUILTIN_CLAMAV_LDB = (
    "ClamAV.Sentinel.RansomNote_Logical;Engine:81-255,Target:0;(0&1);524541444d455f44454352595054;2e6f6e696f6e",
)

_TARGET_TYPE_MATCH = {
    1: frozenset({"pe_executable", "mz_binary"}),
    2: frozenset({"ole_compound", "onenote_package"}),
    3: frozenset({"text", "script"}),
    6: frozenset({"elf_binary"}),
    7: frozenset({"script", "text"}),
}


def _eval_logical_expr(expr: str, hit_indices: set[int]) -> bool:
    """Safely evaluate basic ClamAV logical boolean expressions (0&1, (0|1)&2) without eval()."""
    tokens = re.findall(r"\d+|[&|()]", expr.strip())
    if not tokens:
        return False
    pos = 0

    def _parse_or() -> bool:
        val = _parse_and()
        while pos < len(tokens) and tokens[pos] == "|":
            _advance()
            rhs = _parse_and()
            val = val or rhs
        return val

    def _parse_and() -> bool:
        val = _parse_atom()
        while pos < len(tokens) and tokens[pos] == "&":
            _advance()
            rhs = _parse_atom()
            val = val and rhs
        return val

    def _advance() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def _parse_atom() -> bool:
        if pos >= len(tokens):
            return False
        tok = _advance()
        if tok == "(":
            inner = _parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                _advance()
            return inner
        if tok.isdigit():
            return int(tok) in hit_indices
        return False

    return _parse_or()


def _matches_target_type(target_type: int, file_type: str) -> bool:
    if target_type == 0:
        return True
    allowed = _TARGET_TYPE_MATCH.get(target_type)
    if allowed is None:
        return True
    return file_type in allowed


class ClamAVDetector(BaseDetector):
    """Evaluates ClamAV .hdb/.hsb/.ndb/.ldb signatures and custom CVD databases."""

    detector_id = "sentinel.detector.clamav"
    name = "clamav_engine"
    version = "1.3.3"
    capabilities = (
        DetectorCapability.EXACT_HASH.value,
        DetectorCapability.INDICATOR.value,
    )

    def __init__(self, signature_paths: Optional[list[Path]] = None) -> None:
        self._lock = threading.RLock()
        self._signature_paths = list(signature_paths or [])
        self._sig_set = ClamAVSignatureSet()
        self._importer = ClamAVSignatureImporter()
        self.reload()

    def reload(self) -> None:
        sig_set = ClamAVSignatureSet()
        parse_clamav_ndb_lines(_BUILTIN_CLAMAV_NDB, sig_set)
        parse_clamav_ldb_lines(_BUILTIN_CLAMAV_LDB, sig_set)
        for p in self._signature_paths:
            if p.exists():
                self._importer.load_file(p, sig_set)
        with self._lock:
            self._sig_set = sig_set

    def load_signature_set(self, sig_set: ClamAVSignatureSet) -> None:
        with self._lock:
            self._sig_set = sig_set

    def load_file(self, path: Path) -> ClamAVSignatureSet:
        with self._lock:
            if path not in self._signature_paths:
                self._signature_paths.append(path)
            self._importer.load_file(path, self._sig_set)
            return self._sig_set

    def health(self) -> dict[str, Any]:
        with self._lock:
            return {
                "detector_id": self.detector_id,
                "name": self.name,
                "version": self.version,
                "capabilities": self.capabilities,
                "status": "ready",
                "total_signatures": self._sig_set.total_signatures,
                "sha256_signatures": len(self._sig_set.sha256_hashes),
                "md5_signatures": len(self._sig_set.md5_hashes),
                "ndb_signatures": len(self._sig_set.ndb_signatures),
                "ldb_signatures": len(self._sig_set.ldb_signatures),
                "loaded_version": self._sig_set.version,
            }

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        with self._lock:
            sig_set = self._sig_set

        if sig_set.total_signatures == 0:
            return []

        evidence: list[DetectionEvidence] = []
        sha = (context.sha256 or "").strip().lower()
        if sha and sha in sig_set.false_positives:
            return []

        if sha and sha in sig_set.sha256_hashes:
            hit = sig_set.sha256_hashes[sha]
            if hit.size_bytes is None or hit.size_bytes == context.size_bytes:
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier=hit.name,
                        category="clamav_hash",
                        strength=EvidenceStrength.STRONG,
                        description=f"ClamAV SHA-256 signature match: {hit.name}",
                        file_hash=context.sha256,
                        source="ClamAV HSB",
                        definition_version=sig_set.version,
                    )
                )
                return evidence

        payload: Optional[bytes] = None
        if sig_set.md5_hashes or sig_set.sha1_hashes or sig_set.ndb_signatures or sig_set.ldb_signatures:
            if context.content is not None and (
                context.content_complete or len(context.content) >= context.size_bytes
            ):
                payload = context.content
            elif context.header:
                payload = context.header
            else:
                try:
                    payload = context.read_bytes()
                except Exception:
                    payload = b""

        if payload and sig_set.md5_hashes:
            md5_hex = hashlib.md5(payload, usedforsecurity=False).hexdigest().lower()
            if md5_hex in sig_set.false_positives:
                return []
            md5_hit = sig_set.md5_hashes.get(md5_hex)
            if md5_hit and (md5_hit.size_bytes is None or md5_hit.size_bytes == len(payload)):
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier=md5_hit.name,
                        category="clamav_hash",
                        strength=EvidenceStrength.MODERATE,
                        description=f"ClamAV HDB hash signature match: {md5_hit.name}",
                        file_hash=context.sha256,
                        source="ClamAV HDB",
                        definition_version=sig_set.version,
                    )
                )

        if payload and sig_set.sha1_hashes:
            sha1_hex = hashlib.sha1(payload, usedforsecurity=False).hexdigest().lower()
            if sha1_hex in sig_set.false_positives:
                return []
            sha1_hit = sig_set.sha1_hashes.get(sha1_hex)
            if sha1_hit and (sha1_hit.size_bytes is None or sha1_hit.size_bytes == len(payload)):
                evidence.append(
                    DetectionEvidence(
                        engine=self.name,
                        engine_version=self.version,
                        detector_id=self.detector_id,
                        detector_version=self.version,
                        detector_trust="builtin",
                        identifier=sha1_hit.name,
                        category="clamav_hash",
                        strength=EvidenceStrength.STRONG,
                        description=f"ClamAV HSB SHA-1 signature match: {sha1_hit.name}",
                        file_hash=context.sha256,
                        source="ClamAV HSB",
                        definition_version=sig_set.version,
                    )
                )

        if payload:
            for ndb in sig_set.ndb_signatures:
                if not _matches_target_type(ndb.target_type, context.file_type):
                    continue
                if ndb.compiled_regex is None:
                    continue
                search_buf = payload
                if ndb.offset.isdigit():
                    off = int(ndb.offset)
                    if off >= len(payload):
                        continue
                    search_buf = payload[off : off + 8192]
                if ndb.compiled_regex.search(search_buf):
                    evidence.append(
                        DetectionEvidence(
                            engine=self.name,
                            engine_version=self.version,
                            detector_id=self.detector_id,
                            detector_version=self.version,
                            detector_trust="builtin",
                            identifier=ndb.name,
                            category="clamav_ndb",
                            strength=EvidenceStrength.MODERATE,
                            description=f"ClamAV NDB byte-pattern match: {ndb.name}",
                            file_hash=context.sha256,
                            source="ClamAV NDB",
                            definition_version=sig_set.version,
                        )
                    )

            for ldb in sig_set.ldb_signatures:
                if not _matches_target_type(ldb.target_type, context.file_type):
                    continue
                hits: set[int] = set()
                for idx, (_raw_hex, regex) in enumerate(ldb.subsignatures):
                    if regex is not None and regex.search(payload):
                        hits.add(idx)
                if hits and _eval_logical_expr(ldb.logical_expr, hits):
                    evidence.append(
                        DetectionEvidence(
                            engine=self.name,
                            engine_version=self.version,
                            detector_id=self.detector_id,
                            detector_version=self.version,
                            detector_trust="builtin",
                            identifier=ldb.name,
                            category="clamav_ldb",
                            strength=EvidenceStrength.MODERATE,
                            description=f"ClamAV logical signature match: {ldb.name}",
                            file_hash=context.sha256,
                            source="ClamAV LDB",
                            definition_version=sig_set.version,
                        )
                    )

        return evidence
