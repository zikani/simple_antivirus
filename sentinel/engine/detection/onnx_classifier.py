"""Clean-room GPL-3.0 local ONNX / calibrated static PE machine-learning detector."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.detection.static_analyzer import (
    HIGH_RISK_INJECTION_APIS,
    parse_pe_bytes,
    shannon_entropy,
)
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength
from sentinel.utils.paths import app_data_dir

PE_ML_FEATURE_NAMES: tuple[str, ...] = (
    "file_entropy_norm",
    "max_section_entropy_norm",
    "rwx_section_ratio",
    "virtual_expansion_ratio",
    "packer_section_ratio",
    "has_tls_callbacks",
    "unsigned_pe",
    "malformed_wincert",
    "overlay_ratio",
    "large_overlay_unsigned",
    "high_risk_injection_ratio",
    "zero_exports_ratio",
    "section_count_norm",
    "low_import_count_packed",
    "is_64bit",
    "entrypoint_outside_text",
)


def extract_pe_features(pe_bytes: bytes) -> Optional[list[float]]:
    """Extract normalized deterministic 16-element PE feature vector (clean-room GPL-3.0)."""
    if not pe_bytes or not pe_bytes.startswith(b"MZ"):
        return None
    info = parse_pe_bytes(pe_bytes)
    if not info.valid:
        return None

    size = max(1, len(pe_bytes))
    sec_count = max(1, info.section_count)
    file_ent = shannon_entropy(pe_bytes[: min(size, 512 * 1024)]) / 8.0
    max_sec_ent = min(1.0, info.max_section_entropy / 8.0)
    rwx_ratio = min(1.0, len(info.rwx_sections) / sec_count)
    vexp_ratio = min(1.0, len(info.virtual_expansion_sections) / sec_count)
    packer_ratio = min(1.0, len(info.suspicious_section_names) / sec_count)
    has_tls = 1.0 if info.has_tls_callbacks else 0.0
    unsigned = 1.0 if not info.has_security_directory else 0.0
    malformed_cert = 1.0 if info.win_cert_valid is False else 0.0
    overlay_ratio = min(1.0, info.overlay_bytes / size)
    large_unsigned_overlay = (
        1.0 if (info.overlay_bytes >= 512 * 1024 and not info.has_security_directory) else 0.0
    )
    high_risk_hits = sum(1 for api in info.imported_apis if api in HIGH_RISK_INJECTION_APIS)
    high_risk_ratio = min(1.0, high_risk_hits / 6.0)
    zero_exports = 1.0 if info.export_count == 0 else 0.0
    sec_count_norm = min(1.0, info.section_count / 12.0)
    low_imports_packed = (
        1.0 if (len(info.imported_apis) <= 3 and info.max_section_entropy >= 7.0) else 0.0
    )
    is_64bit = 1.0 if info.is_64bit else 0.0
    ep_outside_text = (
        1.0
        if (info.entry_point_section is not None and info.entry_point_section.lower() != ".text")
        else 0.0
    )

    return [
        round(file_ent, 6),
        round(max_sec_ent, 6),
        round(rwx_ratio, 6),
        round(vexp_ratio, 6),
        round(packer_ratio, 6),
        has_tls,
        unsigned,
        malformed_cert,
        round(overlay_ratio, 6),
        large_unsigned_overlay,
        round(high_risk_ratio, 6),
        zero_exports,
        round(sec_count_norm, 6),
        low_imports_packed,
        is_64bit,
        ep_outside_text,
    ]


# Calibrated baseline logistic weights matching PE_ML_FEATURE_NAMES.
# Tuned so ordinary unsigned minimal binaries stay far below threshold (< 0.25)
# while packed + RWX + high-entropy + injection-API clusters score >= 0.80.
_CALIBRATED_WEIGHTS: tuple[float, ...] = (
    0.45,  # file_entropy_norm
    0.65,  # max_section_entropy_norm
    1.85,  # rwx_section_ratio
    1.55,  # virtual_expansion_ratio
    1.35,  # packer_section_ratio
    0.95,  # has_tls_callbacks
    0.20,  # unsigned_pe
    1.25,  # malformed_wincert
    0.85,  # overlay_ratio
    1.15,  # large_overlay_unsigned
    2.20,  # high_risk_injection_ratio
    0.05,  # zero_exports_ratio
    0.20,  # section_count_norm
    0.95,  # low_import_count_packed
    0.05,  # is_64bit
    0.85,  # entrypoint_outside_text
)
_CALIBRATED_BIAS = -3.15


def _sigmoid(x: float) -> float:
    if x >= 40.0:
        return 1.0
    if x <= -40.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


class ONNXPEClassifierDetector(BaseDetector):
    """
    Local machine-learning PE static analyzer.

    Uses ``onnxruntime`` when an optional SHA-256-verified ``pe_classifier.onnx``
    model + manifest are installed; falls back cleanly to a deterministic,
    bounded linear/logistic PE feature model when ONNX Runtime is absent.
    All findings are emitted strictly as ``WEAK_CONTEXT``.
    """

    detector_id = "sentinel.detector.onnx_pe"
    name = "onnx_pe_classifier"
    version = "1.0.0"
    api_version = "2.0.0"
    trust_level = "builtin"
    max_timeout_seconds = 1.5
    max_evidence_count = 8
    declared_privileges = ("read_snapshot_only",)
    capabilities = (DetectorCapability.STATIC_PE.value, DetectorCapability.HEURISTIC.value)

    def __init__(
        self,
        *,
        model_path: Optional[Path] = None,
        threshold: float = 0.78,
        enabled: bool = True,
    ) -> None:
        self.model_path = model_path or (app_data_dir() / "models" / "pe_classifier.onnx")
        self.threshold = max(0.5, min(0.99, float(threshold)))
        self.enabled = bool(enabled)
        self._session: Any = None
        self._backend = "calibrated_linear_pe"
        self._last_error: Optional[str] = None
        self._init_onnx_session()

    def _init_onnx_session(self) -> None:
        if not self.enabled or not self.model_path.exists() or self.model_path.is_symlink():
            return
        manifest_path = self.model_path.with_suffix(".manifest.json")
        if not manifest_path.exists() or manifest_path.is_symlink():
            self._last_error = "ONNX model skipped: missing companion .manifest.json digest check."
            return
        try:
            meta = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected_sha = str(meta.get("sha256", "")).strip().lower()
            actual_sha = hashlib.sha256(self.model_path.read_bytes()).hexdigest().lower()
            if not expected_sha or expected_sha != actual_sha:
                self._last_error = "ONNX model SHA-256 verification failed."
                return
            import onnxruntime as ort  # type: ignore[import-not-found]

            self._session = ort.InferenceSession(
                str(self.model_path), providers=["CPUExecutionProvider"]
            )
            self._backend = "onnxruntime"
        except Exception as exc:
            self._session = None
            self._backend = "calibrated_linear_pe"
            self._last_error = str(exc)

    def score_features(self, features: list[float]) -> tuple[float, str]:
        if self._session is not None:
            try:
                input_name = self._session.get_inputs()[0].name
                outputs = self._session.run(None, {input_name: [features]})
                raw_out = outputs[0][0]
                score = float(raw_out[-1] if hasattr(raw_out, "__len__") else raw_out)
                return max(0.0, min(1.0, score)), "onnxruntime"
            except Exception as exc:
                self._last_error = str(exc)

        logit = _CALIBRATED_BIAS + sum(w * f for w, f in zip(_CALIBRATED_WEIGHTS, features))
        return _sigmoid(logit), "calibrated_linear_pe"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        if not self.enabled:
            return []
        if context.file_type not in ("pe_executable", "mz_binary") and not (
            context.header.startswith(b"MZ")
        ):
            return []

        data = context.read_bytes(max_bytes=2 * 1024 * 1024)
        features = extract_pe_features(data)
        if features is None:
            return []

        score, backend = self.score_features(features)
        if score < self.threshold:
            return []

        contributions = sorted(
            (
                (w * f, fname)
                for w, f, fname in zip(_CALIBRATED_WEIGHTS, features, PE_ML_FEATURE_NAMES)
                if f > 0.0
            ),
            reverse=True,
        )
        top_features = [fname for _val, fname in contributions[:4]]

        return [
            DetectionEvidence(
                engine=self.name,
                engine_version=self.version,
                detector_id=self.detector_id,
                detector_version=self.version,
                detector_trust="builtin",
                identifier=f"ml_pe_anomalous_{backend}",
                category="ml_classification",
                strength=EvidenceStrength.WEAK_CONTEXT,
                description=(
                    f"Local PE classifier ({backend}) scored anomaly probability "
                    f"{score:.2f} >= {self.threshold:.2f} (signals: {', '.join(top_features)})."
                ),
                file_hash=context.sha256,
                source="local_ml",
                metadata={
                    "ml_score": round(score, 4),
                    "threshold": self.threshold,
                    "model_backend": backend,
                    "top_features": top_features,
                },
            )
        ]

    def health(self) -> dict[str, object]:
        base = super().health()
        base["model_backend"] = self._backend
        base["model_loaded"] = self._session is not None
        base["enabled"] = self.enabled
        if self._last_error:
            base["note"] = self._last_error
        return base
