"""Pluggable detection modules for Sentinel Core."""

from sentinel.engine.detection.authenticode import AuthenticodeResult, verify_authenticode_file
from sentinel.engine.detection.base import BaseDetector, Detector, FileContext
from sentinel.engine.detection.clamav_engine import ClamAVDetector
from sentinel.engine.detection.document_analyzer import DocumentStaticAnalyzer
from sentinel.engine.detection.elf_analyzer import ELFStaticAnalyzer
from sentinel.engine.detection.hash_engine import HashDetector
from sentinel.engine.detection.heuristic_engine import HeuristicDetector
from sentinel.engine.detection.onnx_classifier import ONNXPEClassifierDetector
from sentinel.engine.detection.script_analyzer import ScriptStaticAnalyzer
from sentinel.engine.detection.signature_engine import SignatureIndicatorDetector
from sentinel.engine.detection.similarity import SimilarityDetector
from sentinel.engine.detection.static_analyzer import PEStaticAnalyzer
from sentinel.engine.detection.yara_engine import YaraDetector

__all__ = [
    "AuthenticodeResult",
    "BaseDetector",
    "ClamAVDetector",
    "Detector",
    "DocumentStaticAnalyzer",
    "ELFStaticAnalyzer",
    "FileContext",
    "HashDetector",
    "HeuristicDetector",
    "ONNXPEClassifierDetector",
    "PEStaticAnalyzer",
    "ScriptStaticAnalyzer",
    "SignatureIndicatorDetector",
    "SimilarityDetector",
    "YaraDetector",
    "verify_authenticode_file",
]
