"""Safe static inspection of Office documents (OOXML/OLE2 macros) and PDF structures."""

from __future__ import annotations

import io
import posixpath
import re
from typing import Optional
import zipfile
import zlib

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

_OFFICE_EXTENSIONS = frozenset(
    {".doc", ".docx", ".docm", ".dotm", ".xls", ".xlsx", ".xlsm", ".xltm", ".xlam", ".ppt", ".pptx", ".pptm", ".potm", ".rtf"}
)

_VBA_AUTOEXEC_RE = re.compile(
    rb"(?:AutoOpen|Auto_Open|AutoExec|Document_Open|Workbook_Open|Document_Close|AutoClose)",
    re.IGNORECASE,
)
_VBA_EXEC_RE = re.compile(
    rb"(?:WScript\.Shell|Shell\.Application|\bShell\b|CreateObject|MSXML2\.XMLHTTP|"
    rb"URLDownloadToFile|WinHttpRequest|powershell|cmd\.exe)",
    re.IGNORECASE,
)
_EXTERNAL_REL_RE = re.compile(
    rb'TargetMode=["\']External["\'][^>]*Target=["\']([^"\']+)["\']|'
    rb'Target=["\']((?:https?|file|ms-msdt):[^"\']+|\\\\[^"\']+)["\'][^>]*TargetMode=["\']External["\']',
    re.IGNORECASE,
)
_OLE_MACRO_STREAM_RE = re.compile(r"(?:_VBA_PROJECT|Macros|VBA|PROJECTwm)", re.IGNORECASE)

_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_MAX_DECOMPRESSED_PER_STREAM = 512 * 1024
_PDF_MAX_STREAMS = 16


def _normalize_pdf_names(raw: bytes) -> bytes:
    """Decode PDF #XX hex escapes in name tokens (e.g., /J#53 -> /JS) safely."""
    return _PDF_HEX_ESCAPE_RE.sub(lambda m: bytes.fromhex(m.group(1).decode("ascii")), raw)


def _decompress_zlib_bounded(payload: bytes, limit: int) -> Optional[bytes]:
    try:
        dec = zlib.decompressobj()
        out = dec.decompress(payload, limit)
        if dec.unconsumed_tail:
            # Truncated cleanly at budget
            return out
        return out
    except zlib.error:
        return None


class DocumentStaticAnalyzer(BaseDetector):
    """
    Statically inspects OOXML Office files, OLE2 compound documents, and PDFs
    without executing macros, JavaScript, or external references.
    """

    detector_id = "sentinel.detector.document_static"
    name = "document_analyzer"
    version = "1.0.0"
    capabilities = (DetectorCapability.STATIC_DOCUMENT.value,)

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ext = context.path.suffix.lower()
        header = context.header

        if context.file_type == "pdf_document" or header.startswith(b"%PDF-"):
            return self._inspect_pdf(context)

        if context.file_type == "ole_compound" or header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return self._inspect_ole2(context)

        if header.startswith(b"PK\x03\x04") and ext in _OFFICE_EXTENSIONS:
            return self._inspect_ooxml(context)

        return []

    def _inspect_ooxml(self, context: FileContext) -> list[DetectionEvidence]:
        data = context.read_bytes(max_bytes=8 * 1024 * 1024)
        evidence: list[DetectionEvidence] = []
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()[:1000]
                vba_entries: list[zipfile.ZipInfo] = []
                rel_entries: list[zipfile.ZipInfo] = []
                has_activex = False

                for info in infos:
                    norm = posixpath.normpath(info.filename.replace("\\", "/")).lower()
                    if norm.endswith("vbaproject.bin") or norm.endswith("vbadata.xml"):
                        vba_entries.append(info)
                    elif norm.endswith(".rels"):
                        rel_entries.append(info)
                    elif "/activex/" in norm or norm.startswith("activex/"):
                        has_activex = True

                macro_autoexec = False
                macro_exec = False
                for vinfo in vba_entries[:4]:
                    if vinfo.file_size > 4 * 1024 * 1024:
                        continue
                    blob = zf.read(vinfo)
                    if _VBA_AUTOEXEC_RE.search(blob):
                        macro_autoexec = True
                    if _VBA_EXEC_RE.search(blob):
                        macro_exec = True

                external_targets: list[str] = []
                for rinfo in rel_entries[:32]:
                    if rinfo.file_size > 512 * 1024:
                        continue
                    rblob = zf.read(rinfo)
                    for match in _EXTERNAL_REL_RE.finditer(rblob):
                        target = (match.group(1) or match.group(2) or b"").decode(
                            "utf-8", errors="replace"
                        )
                        if target:
                            external_targets.append(target)

                if vba_entries:
                    if macro_autoexec and macro_exec:
                        evidence.append(
                            DetectionEvidence(
                                engine=self.name,
                                engine_version=self.version,
                                detector_id=self.detector_id,
                                detector_version=self.version,
                                detector_trust="builtin",
                                identifier="ooxml_vba_autoexec_dropper",
                                category="document_macro",
                                strength=EvidenceStrength.MODERATE,
                                description=(
                                    "Office OOXML document contains VBA macro combining auto-execution "
                                    "triggers with shell/download APIs."
                                ),
                                file_hash=context.sha256,
                                metadata={
                                    "macro_streams": [v.filename for v in vba_entries],
                                    "has_activex": has_activex,
                                },
                            )
                        )
                    else:
                        evidence.append(
                            DetectionEvidence(
                                engine=self.name,
                                engine_version=self.version,
                                detector_id=self.detector_id,
                                detector_version=self.version,
                                detector_trust="builtin",
                                identifier="ooxml_vba_macro_present",
                                category="document_macro",
                                strength=EvidenceStrength.WEAK_CONTEXT,
                                description="Office OOXML document contains embedded VBA macro stream.",
                                file_hash=context.sha256,
                                metadata={"macro_streams": [v.filename for v in vba_entries]},
                            )
                        )

                if external_targets:
                    is_remote_template = any(
                        t.lower().startswith(("http://", "https://", "\\\\", "ms-msdt:", "file://"))
                        for t in external_targets
                    )
                    if is_remote_template:
                        evidence.append(
                            DetectionEvidence(
                                engine=self.name,
                                engine_version=self.version,
                                detector_id=self.detector_id,
                                detector_version=self.version,
                                detector_trust="builtin",
                                identifier="ooxml_external_template_injection",
                                category="document_exploit",
                                strength=EvidenceStrength.MODERATE,
                                description=(
                                    "Office OOXML relationship declares external remote template/URI: "
                                    + external_targets[0][:120]
                                ),
                                file_hash=context.sha256,
                                metadata={"external_targets": external_targets[:8]},
                            )
                        )
        except (zipfile.BadZipFile, OSError):
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="malformed_ooxml_container",
                    category="document_structure",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="OOXML document ZIP container is malformed or truncated.",
                    file_hash=context.sha256,
                )
            )
        return evidence

    def _inspect_ole2(self, context: FileContext) -> list[DetectionEvidence]:
        data = context.read_bytes(max_bytes=8 * 1024 * 1024)
        # Inspect UTF-16LE strings (OLE directory stream names) and ASCII/UTF-16 VBA payloads
        utf16_text = data[: min(len(data), 1024 * 1024)].decode("utf-16-le", errors="ignore")
        has_vba_dir = bool(_OLE_MACRO_STREAM_RE.search(utf16_text)) or (b"_VBA_PROJECT" in data)
        has_auto = bool(_VBA_AUTOEXEC_RE.search(data))
        has_exec = bool(_VBA_EXEC_RE.search(data))

        evidence: list[DetectionEvidence] = []
        if has_vba_dir and has_auto and has_exec:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="ole2_vba_autoexec_dropper",
                    category="document_macro",
                    strength=EvidenceStrength.MODERATE,
                    description=(
                        "Legacy OLE2 Office document embeds VBA macro streams with "
                        "auto-exec triggers and shell/download calls."
                    ),
                    file_hash=context.sha256,
                )
            )
        elif has_vba_dir:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="ole2_vba_macro_present",
                    category="document_macro",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description="Legacy OLE2 compound document contains VBA macro directory streams.",
                    file_hash=context.sha256,
                )
            )
        return evidence

    def _inspect_pdf(self, context: FileContext) -> list[DetectionEvidence]:
        data = context.read_bytes(max_bytes=4 * 1024 * 1024)
        normalized_blobs = [_normalize_pdf_names(data)]

        # Bounded /FlateDecode inspection without external dependencies
        stream_count = 0
        for match in _PDF_STREAM_RE.finditer(data):
            if stream_count >= _PDF_MAX_STREAMS:
                break
            stream_count += 1
            raw_stream = match.group(1)
            if not raw_stream or len(raw_stream) > 2 * 1024 * 1024:
                continue
            dec = _decompress_zlib_bounded(raw_stream, _PDF_MAX_DECOMPRESSED_PER_STREAM)
            if dec:
                normalized_blobs.append(_normalize_pdf_names(dec))

        combined = b"\n".join(normalized_blobs)
        has_js = bool(re.search(rb"/(?:JavaScript|JS)(?=[\s/<>\[\(])", combined))
        has_auto = bool(re.search(rb"/(?:OpenAction|AA)(?=[\s/<>\[\(])", combined))
        has_launch = bool(re.search(rb"/Launch(?=[\s/<>\[\(])", combined))
        has_embedded = bool(re.search(rb"/EmbeddedFile(?:s)?(?=[\s/<>\[\(])", combined))
        has_hex_obfuscation = len(_PDF_HEX_ESCAPE_RE.findall(data[:65536])) >= 4

        evidence: list[DetectionEvidence] = []
        if has_launch and (has_auto or has_js):
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pdf_launch_auto_exploit",
                    category="document_exploit",
                    strength=EvidenceStrength.STRONG,
                    description=(
                        "PDF combines external /Launch execution action with automatic trigger or JavaScript."
                    ),
                    file_hash=context.sha256,
                    metadata={
                        "has_js": has_js,
                        "has_auto": has_auto,
                        "has_launch": has_launch,
                        "hex_obfuscated": has_hex_obfuscation,
                    },
                )
            )
        elif has_js and has_auto:
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pdf_auto_javascript",
                    category="document_exploit",
                    strength=EvidenceStrength.MODERATE,
                    description="PDF executes embedded JavaScript automatically via /OpenAction or /AA.",
                    file_hash=context.sha256,
                    metadata={
                        "has_js": has_js,
                        "has_auto": has_auto,
                        "has_embedded": has_embedded,
                        "hex_obfuscated": has_hex_obfuscation,
                    },
                )
            )
        elif has_js or has_launch or has_embedded:
            features = [
                label
                for label, flag in (
                    ("/JavaScript", has_js),
                    ("/Launch", has_launch),
                    ("/EmbeddedFile", has_embedded),
                )
                if flag
            ]
            evidence.append(
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="pdf_active_content_context",
                    category="document_context",
                    strength=EvidenceStrength.WEAK_CONTEXT,
                    description=f"PDF contains active capability tags: {', '.join(features)}.",
                    file_hash=context.sha256,
                    metadata={"features": features},
                )
            )
        return evidence
