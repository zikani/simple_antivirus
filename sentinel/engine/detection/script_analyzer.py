"""Safe static non-executing script inspection for PowerShell, batch, VBS, JS, HTA, WSH, and Python."""

from __future__ import annotations

import re

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.file_reader import read_bounded_bytes

SCRIPT_EXTENSIONS = frozenset(
    {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".wsh", ".sct", ".py"}
)

_ENCODED_CMD_RE = re.compile(
    r"(?:(?:^|\s)-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}|\[convert\]::frombase64string)",
    re.IGNORECASE,
)
_DOWNLOAD_CRADLE_RE = re.compile(
    r"(?:invoke-webrequest|new-object\s+system\.net\.webclient|downloadstring|downloadfile|"
    r"bitsadmin\s+/transfer|certutil(?:\.exe)?\s+-(?:urlcache|decode)|"
    r"mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?\s+[^;\r\n]*/i:|"
    r"rundll32(?:\.exe)?\s+[^;\r\n]*javascript:)",
    re.IGNORECASE,
)
_DYNAMIC_EXEC_RE = re.compile(
    r"(?:invoke-expression|\biex\b|wscript\.shell|shell\.application|"
    r"frombase64string|win32_process.*create|amsiinitfailed|amsiutils|"
    r"(?:mshta(?:\.exe)?\s+|(?:vbscript|javascript):)\s*(?:vbscript:|javascript:)?\s*(?:execute|eval|createobject))",
    re.IGNORECASE,
)
_CHAR_STITCH_RE = re.compile(r"(?:\[char\]\s*\d+\s*[-+,]){4,}", re.IGNORECASE)


class ScriptStaticAnalyzer(BaseDetector):
    """Safely scans text scripts statically without executing or interpreting content."""

    name = "script_analyzer"
    version = "1.1.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ext = context.path.suffix.lower()
        if ext not in SCRIPT_EXTENSIONS and context.file_type != "script":
            return []

        raw = read_bounded_bytes(context.path, max_bytes=1024 * 1024)

        if b"\x00" in raw[:4096]:
            # UTF-16LE BOM / encoded PowerShell or binary disguise
            text = raw.decode("utf-16-le", errors="replace")
        else:
            text = raw.decode("utf-8", errors="ignore")

        if not text.strip():
            return []

        indicators: list[str] = []
        if _ENCODED_CMD_RE.search(text):
            indicators.append("encoded_command")
        if _DOWNLOAD_CRADLE_RE.search(text):
            indicators.append("download_cradle")
        if _DYNAMIC_EXEC_RE.search(text):
            indicators.append("dynamic_eval")
        if _CHAR_STITCH_RE.search(text):
            indicators.append("char_obfuscation")

        if not indicators:
            return []

        # Ordinary script with a single weak pattern stays contextual;
        # combined encoded + download/eval cradles raise MODERATE suspicion.
        if len(indicators) >= 2:
            return [
                DetectionEvidence(
                    engine=self.name,
                    engine_version=self.version,
                    identifier="+".join(indicators),
                    category="script_obfuscation_cradle",
                    strength=EvidenceStrength.MODERATE,
                    description=f"Script combines suspicious execution indicators: {', '.join(indicators)}",
                    file_hash=context.sha256,
                    metadata={"indicators": indicators},
                )
            ]

        return [
            DetectionEvidence(
                engine=self.name,
                engine_version=self.version,
                identifier=indicators[0],
                category="script_context",
                strength=EvidenceStrength.WEAK_CONTEXT,
                description=f"Script contains contextual execution construct: {indicators[0]}",
                file_hash=context.sha256,
                metadata={"indicators": indicators},
            )
        ]
