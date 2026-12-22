"""Pure-Python PE ImpHash and bounded rolling fuzzy-similarity detector (supporting evidence only)."""

from __future__ import annotations

import hashlib
from typing import Iterable, Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

_FUZZY_MAX_BYTES = 4 * 1024 * 1024
_WINDOW = 7
_MIN_BLOCK = 64
_MAX_BLOCK = 8192
_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def compute_pe_imphash(import_pairs: Iterable[tuple[str, str]]) -> str:
    """
    Compute a deterministic, pefile-compatible lowercased ImpHash across parsed (dll, api) pairs.
    Returns "" when no named imports exist.
    """
    tokens: list[str] = []
    for dll_name, api_name in import_pairs:
        dll = dll_name.strip().lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll.endswith(ext):
                dll = dll[: -len(ext)]
                break
        sym = api_name.strip().lower()
        if dll and sym:
            tokens.append(f"{dll}.{sym}")
    if not tokens:
        return ""
    return hashlib.md5(",".join(tokens).encode("utf-8"), usedforsecurity=False).hexdigest()


def _pick_block_size(length: int) -> int:
    if length <= 0:
        return _MIN_BLOCK
    bs = _MIN_BLOCK
    while bs * 64 < length and bs < _MAX_BLOCK:
        bs *= 2
    return bs


def _spamsum_pass(data: bytes, block_size: int) -> tuple[str, str]:
    """Compute a bounded ssdeep-style rolling-trigger digest pair for a block size."""
    h1: list[str] = []
    h2: list[str] = []
    roll_window = [0] * _WINDOW
    roll_idx = 0
    r1 = 0
    r2 = 0
    r3 = 0

    fnv1 = 0x28021967
    fnv2 = 0x28021967
    fnv_prime = 0x01000193

    for b in data:
        # Rolling hash update (Alder-style)
        r2 -= r1
        r2 += _WINDOW * b
        r1 += b
        r1 -= roll_window[roll_idx]
        roll_window[roll_idx] = b
        roll_idx = (roll_idx + 1) % _WINDOW
        r3 = ((r3 << 5) ^ b) & 0xFFFFFFFF
        rh = (r1 + r2 + r3) & 0xFFFFFFFF

        fnv1 = ((fnv1 * fnv_prime) ^ b) & 0xFFFFFFFF
        fnv2 = ((fnv2 * fnv_prime) ^ b) & 0xFFFFFFFF

        if (rh % block_size) == (block_size - 1):
            h1.append(_BASE64_ALPHABET[fnv1 & 63])
            fnv1 = 0x28021967
            if len(h1) >= 64:
                break
        if (rh % (block_size * 2)) == (block_size * 2 - 1):
            h2.append(_BASE64_ALPHABET[fnv2 & 63])
            fnv2 = 0x28021967

    h1.append(_BASE64_ALPHABET[fnv1 & 63])
    h2.append(_BASE64_ALPHABET[fnv2 & 63])
    return "".join(h1[:64]), "".join(h2[:32])


def compute_fuzzy_digest(data: bytes) -> str:
    """Compute a bounded fuzzy similarity signature formatted as '<block_size>:<h1>:<h2'>."""
    bounded = data[:_FUZZY_MAX_BYTES]
    if len(bounded) < 64:
        return ""
    bs = _pick_block_size(len(bounded))
    h1, h2 = _spamsum_pass(bounded, bs)
    while bs > _MIN_BLOCK and len(h1) < 16:
        bs //= 2
        h1, h2 = _spamsum_pass(bounded, bs)
    return f"{bs}:{h1}:{h2}"


def _levenshtein_similarity(a: str, b: str) -> int:
    if not a or not b:
        return 0
    if a == b:
        return 100
    la, lb = len(a), len(b)
    prev = list(range(lb + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    dist = prev[lb]
    max_len = max(la, lb)
    return max(0, min(100, int(round(100.0 * (1.0 - (dist / max_len))))))


def compare_fuzzy_digests(sig_a: str, sig_b: str) -> int:
    """Compare two '<block_size>:<h1>:<h2'> digests and return similarity score 0..100."""
    try:
        bs_a_s, h1_a, h2_a = sig_a.split(":", 2)
        bs_b_s, h1_b, h2_b = sig_b.split(":", 2)
        bs_a, bs_b = int(bs_a_s), int(bs_b_s)
    except ValueError:
        return 0

    if bs_a == bs_b:
        return max(_levenshtein_similarity(h1_a, h1_b), _levenshtein_similarity(h2_a, h2_b))
    if bs_a == bs_b * 2:
        return _levenshtein_similarity(h1_a, h2_b)
    if bs_b == bs_a * 2:
        return _levenshtein_similarity(h2_a, h1_b)
    return 0


class SimilarityDetector(BaseDetector):
    """
    Evaluates PE ImpHash and structural fuzzy-hash similarity clusters from DefinitionStore.
    Strictly emits WEAK_CONTEXT evidence — never serves as sole proof of malware.
    """

    detector_id = "sentinel.detector.similarity"
    name = "similarity_engine"
    version = "1.3.1"
    capabilities = (DetectorCapability.SIMILARITY.value,)

    def __init__(self, definition_store: Optional[DefinitionStore] = None) -> None:
        self.definition_store = definition_store
        self._imphashes: dict[str, str] = {}
        self._fuzzy_clusters: list[tuple[str, str]] = []
        if definition_store is not None:
            self.reload()

    def reload(self) -> None:
        if self.definition_store is None:
            self._imphashes = {}
            self._fuzzy_clusters = []
            return
        imp_map: dict[str, str] = {}
        for raw in self.definition_store.get_indicators("suspicious_imphashes"):
            parts = raw.split("|", 1)
            digest = parts[0].strip().lower()
            family = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "Malware.ImpHashCluster"
            if len(digest) == 32:
                imp_map[digest] = family
        clusters: list[tuple[str, str]] = []
        for raw in self.definition_store.get_indicators("fuzzy_clusters"):
            parts = raw.split("|", 1)
            if len(parts) == 2 and ":" in parts[0]:
                clusters.append((parts[0].strip(), parts[1].strip() or "Malware.FuzzyCluster"))
        self._imphashes = imp_map
        self._fuzzy_clusters = clusters

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        evidence: list[DetectionEvidence] = []
        imphash = str(context.extra.get("pe_imphash") or "").strip().lower()
        if not imphash and (context.file_type in ("pe_executable", "mz_binary") or context.header.startswith(b"MZ")):
            from sentinel.engine.detection.static_analyzer import parse_pe_bytes

            data = context.read_bytes(max_bytes=_FUZZY_MAX_BYTES)
            pe_info = parse_pe_bytes(data)
            if pe_info.valid and pe_info.imphash:
                imphash = pe_info.imphash
                context.extra["pe_imphash"] = imphash
        else:
            data = b""

        if imphash and imphash in self._imphashes:
            family = self._imphashes[imphash]
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier=f"imphash:{imphash[:12]}",
                    category="similarity_imphash",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"PE import hash matches known malware cluster ({family}; corroborating evidence only).",
                    file_hash=context.sha256,
                    metadata={"imphash": imphash, "family": family},
                )
            )

        if self._fuzzy_clusters and context.size_bytes >= 128:
            if not data:
                data = context.read_bytes(max_bytes=_FUZZY_MAX_BYTES)
            sig = compute_fuzzy_digest(data)
            if sig:
                best_score = 0
                best_family = ""
                for cluster_sig, family in self._fuzzy_clusters:
                    score = compare_fuzzy_digests(sig, cluster_sig)
                    if score > best_score:
                        best_score = score
                        best_family = family
                if best_score >= 70:
                    evidence.append(
                        DetectionEvidence(
                            engine=self.name,
                            engine_version=self.version,
                            detector_id=self.detector_id,
                            detector_version=self.version,
                            detector_trust="builtin",
                            identifier="fuzzy_similarity_cluster",
                            category="similarity_fuzzy",
                            strength=EvidenceStrength.WEAK_CONTEXT,
                            description=(
                                f"Structural fuzzy similarity ({best_score}%) with {best_family} "
                                "(supporting evidence only)."
                            ),
                            file_hash=context.sha256,
                            metadata={"similarity_score": best_score, "family": best_family, "fuzzy_digest": sig},
                        )
                    )

        return evidence
