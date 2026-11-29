"""Safe static non-executing script inspection for PowerShell, batch, VBS, JS, and Python."""

from __future__ import annotations

import re

from sentinel.engine.detection.base import BaseDetector, FileContext
from sentinel.engine.models import DetectionEvidence, EvidenceStrength
from sentinel.engine.scanning.file_reader import read_bounded_bytes

SCRIPT_EXTENSIONS = frozenset({".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".wsf", ".py"})

_ENCODED_CMD_RE = re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}", re.IGNORECASE)
_DOWNLOAD_CRADLE_RE = re.compile(
    r"(?:invoke-webrequest|new-object\s+system\.net\.webclient|downloadstring|downloadfile|bitsadmin|certutil\s+-urlcache)",
    re.IGNORECASE,
)
_DYNAMIC_EXEC_RE = re.compile(
    r"(?:invoke-expression|\biex\b|wscript\.shell|shell\.application|frombase64string)",
    re.IGNORECASE,
)


class ScriptStaticAnalyzer(BaseDetector):
    """Safely scans text scripts statically without executing or interpreting content."""

    name = "script_analyzer"
    version = "1.0.0"

    def inspect(self, context: FileContext) -> list[DetectionEvidence]:
        ext = context.path.suffix.lower()
        if ext not in SCRIPT_EXTENSIONS and context.file_type != "script":
            return []

        try:
            raw = read_bounded_bytes(context.path, max_bytes=1024 * 1024)
        except OSError:
            return []

        if b"\x00" in raw[:4096]:
            # UTF-16LE BOM / encoded PowerShell or binary disguise
            try:
                text = raw.decode("utf-16-le", errors="ignore")
            except Exception:
                return []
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
