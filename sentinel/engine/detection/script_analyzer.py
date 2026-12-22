"""Safe static non-executing script inspection and de-obfuscation for PowerShell, batch, VBS, JS, HTA, Bash, and Python."""

from __future__ import annotations

import base64
import math
import re

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.models import DetectionEvidence, DetectorCapability, EvidenceStrength

SCRIPT_EXTENSIONS = frozenset(
    {
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".hta",
        ".wsf",
        ".wsh",
        ".sct",
        ".py",
        ".sh",
        ".bash",
    }
)

_ENCODED_CMD_RE = re.compile(
    r"(?:(?:^|\s)-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{24,})|"
    r"\[(?:system\.)?convert\]::frombase64string\s*\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]\s*\)|"
    r"\batob\s*\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]\s*\)|"
    r"\bbase64_decode\s*\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]\s*\))",
    re.IGNORECASE,
)
_DOWNLOAD_CRADLE_RE = re.compile(
    r"(?:invoke-webrequest|new-object\s+system\.net\.webclient|downloadstring|downloadfile|"
    r"bitsadmin\s+/transfer|certutil(?:\.exe)?\s+-(?:urlcache|decode)|"
    r"mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?\s+[^;\r\n]*/i:|"
    r"rundll32(?:\.exe)?\s+[^;\r\n]*javascript:|"
    r"(?:curl|wget)\s+[^\r\n|]+\|\s*(?:ba)?sh\b)",
    re.IGNORECASE,
)
_DYNAMIC_EXEC_RE = re.compile(
    r"(?:invoke-expression|\biex\b|wscript\.shell|shell\.application|activexobject\s*\(|"
    r"frombase64string|win32_process[^\r\n]*create|string\.fromcharcode|"
    r"(?:mshta(?:\.exe)?\s+|(?:vbscript|javascript):)\s*(?:vbscript:|javascript:)?\s*(?:execute|eval|createobject))",
    re.IGNORECASE,
)
_AMSI_EVASION_RE = re.compile(
    r"(?:amsiinitfailed|amsiutils|amsiscanbuffer|amsicontext|etweventwrite|"
    r"reflection\.assembly.*gettype.*amsi)",
    re.IGNORECASE,
)
_CHAR_STITCH_RE = re.compile(r"(?:\[char\]\s*\d+\s*[-+,]){4,}", re.IGNORECASE)
_PS_FORMAT_RE = re.compile(r"['\"](?:\{\d+\}){3,}['\"]\s*-f\s+", re.IGNORECASE)
_BACKTICK_OBF_RE = re.compile(r"(?:[A-Za-z]`[A-Za-z]){4,}")
_CARET_OBF_RE = re.compile(r"(?:[A-Za-z]\^[A-Za-z]){4,}")
_REVERSE_SHELL_RE = re.compile(
    r"(?:/dev/tcp/\S+/\d+|mkfifo\s+[^\r\n]*nc\s+|nc(?:\.exe)?\s+-[ev]\s+)",
    re.IGNORECASE,
)

_MAX_DECODE_BLOBS = 16
_MAX_DECODED_TOTAL = 128 * 1024


def _text_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_decoded_payloads(text: str) -> list[str]:
    decoded_blobs: list[str] = []
    total_chars = 0
    for idx, match in enumerate(_ENCODED_CMD_RE.finditer(text)):
        if idx >= _MAX_DECODE_BLOBS or total_chars >= _MAX_DECODED_TOTAL:
            break
        b64 = next((g for g in match.groups() if g), "")
        if not b64:
            continue
        padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
        try:
            raw = base64.b64decode(padded[:65536], validate=False)
        except Exception:
            continue
        if not raw:
            continue
        # Handle UTF-16LE encoded PowerShell -EncodedCommand payloads as well as UTF-8
        if b"\x00" in raw[:64]:
            dec_text = raw.decode("utf-16-le", errors="ignore")
        else:
            dec_text = raw.decode("utf-8", errors="ignore")
        dec_text = dec_text.strip()
        if dec_text:
            decoded_blobs.append(dec_text)
            total_chars += len(dec_text)
    return decoded_blobs


class ScriptStaticAnalyzer(BaseDetector):
    """Safely scans and statically de-obfuscates scripts without executing content."""

    detector_id = "sentinel.detector.script_static"
    name = "script_analyzer"
    version = "1.2.0"
    capabilities = (DetectorCapability.STATIC_SCRIPT.value,)

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ext = context.path.suffix.lower()
        if ext not in SCRIPT_EXTENSIONS and context.file_type != "script":
            return []

        raw = context.read_bytes(max_bytes=1024 * 1024)
        if b"\x00" in raw[:4096]:
            text = raw.decode("utf-16-le", errors="replace")
        else:
            text = raw.decode("utf-8", errors="ignore")

        if not text.strip():
            return []

        indicators: list[str] = []
        decoded_blobs = _extract_decoded_payloads(text)
        # Normalize backtick/caret escape obfuscation for pattern checks on normalized copy
        de_escaped = text.replace("`", "")
        if ext in (".bat", ".cmd"):
            de_escaped = de_escaped.replace("^", "")

        combined_corpus = "\n".join([text, de_escaped, *decoded_blobs])

        if _ENCODED_CMD_RE.search(text):
            indicators.append("encoded_command")
        if _DOWNLOAD_CRADLE_RE.search(combined_corpus):
            indicators.append("download_cradle")
        if _DYNAMIC_EXEC_RE.search(combined_corpus):
            indicators.append("dynamic_eval")
        if _AMSI_EVASION_RE.search(combined_corpus):
            indicators.append("amsi_etw_evasion")
        if _CHAR_STITCH_RE.search(text) or _PS_FORMAT_RE.search(text):
            indicators.append("string_format_obfuscation")
        if _BACKTICK_OBF_RE.search(text) or _CARET_OBF_RE.search(text):
            indicators.append("escape_token_obfuscation")
        if _REVERSE_SHELL_RE.search(combined_corpus):
            indicators.append("reverse_shell_primitive")
        if len(text) >= 256 and _text_entropy(text[:16384]) >= 5.75:
            indicators.append("high_script_entropy")

        # Keep single weak signal contextual, never false-positive on benign admin scripts
        if not indicators:
            return []

        decoded_threat = any(
            _DOWNLOAD_CRADLE_RE.search(b)
            or _DYNAMIC_EXEC_RE.search(b)
            or _AMSI_EVASION_RE.search(b)
            or _REVERSE_SHELL_RE.search(b)
            for b in decoded_blobs
        )
        strong_combo = (
            decoded_threat
            or (
                "amsi_etw_evasion" in indicators
                and ("encoded_command" in indicators or "dynamic_eval" in indicators)
            )
            or ("reverse_shell_primitive" in indicators and len(indicators) >= 2)
            or len(indicators) >= 4
        )

        if strong_combo:
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="+".join(indicators[:4]),
                    category="script_obfuscation_cradle",
                    strength=EvidenceStrength.STRONG,
                    description=(
                        "Script exhibits obfuscated or multi-stage execution primitives: "
                        + ", ".join(indicators)
                    ),
                    file_hash=context.sha256,
                    metadata={
                        "indicators": indicators,
                        "decoded_payload_count": len(decoded_blobs),
                    },
                )
            ]

        if len(indicators) >= 2:
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    detector_id=self.detector_id,
                    detector_version=self.version,
                    detector_trust="builtin",
                    identifier="+".join(indicators[:4]),
                    category="script_obfuscation_cradle",
                    strength=EvidenceStrength.MODERATE,
                    description=f"Script combines suspicious execution indicators: {', '.join(indicators)}",
                    file_hash=context.sha256,
                    metadata={
                        "indicators": indicators,
                        "decoded_payload_count": len(decoded_blobs),
                    },
                )
            ]

        return [
            DetectionEvidence(
                engine=self.name,
                engine_version=self.version,
                detector_id=self.detector_id,
                detector_version=self.version,
                detector_trust="builtin",
                identifier=indicators[0],
                category="script_context",
                strength=EvidenceStrength.WEAK_CONTEXT,
                description=f"Script contains contextual execution construct: {indicators[0]}",
                file_hash=context.sha256,
                metadata={"indicators": indicators},
            )
        ]
