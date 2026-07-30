"""Signature detection and threat classification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sentinel.core.constants import EICAR_STRING
from sentinel.core.models import ThreatType
from sentinel.utils.paths import signatures_path


class SignatureDB:
    def __init__(self):
        self._data: dict = {}
        self.load()

    def load(self) -> None:
        path = signatures_path()
        if path.exists():
            with open(path, encoding="utf-8") as f:
                self._data = json.load(f)
        else:
            self._data = {
                "version": "1.0",
                "hash_blacklist": [],
                "suspicious_extensions": [".exe.js", ".scr", ".pif", ".bat.exe", ".cmd.exe", ".vbs", ".js.exe"],
                "double_extension_patterns": [".pdf.exe", ".doc.exe", ".jpg.exe", ".png.exe", ".txt.exe"],
                "heuristic_folders": ["Downloads", "Temp", "tmp"],
                "heuristic_extensions": [".exe", ".dll", ".scr", ".com"],
            }

    def reload(self) -> str:
        self.load()
        return self._data.get("version", "1.0")

    @property
    def version(self) -> str:
        return self._data.get("version", "1.0")

    @property
    def hash_blacklist(self) -> list[str]:
        return self._data.get("hash_blacklist", [])

    @property
    def suspicious_extensions(self) -> list[str]:
        return self._data.get("suspicious_extensions", [])

    @property
    def double_extension_patterns(self) -> list[str]:
        return self._data.get("double_extension_patterns", [])

    @property
    def heuristic_folders(self) -> list[str]:
        return self._data.get("heuristic_folders", [])

    @property
    def heuristic_extensions(self) -> list[str]:
        return self._data.get("heuristic_extensions", [])


class SignatureChecker:
    def __init__(self, db: SignatureDB):
        self.db = db

    def check_eicar(self, file_path: Path) -> tuple[bool, str]:
        try:
            with open(file_path, "rb") as f:
                content = f.read(128)
            if EICAR_STRING in content:
                return True, "EICAR test string detected"
        except (OSError, IOError):
            pass
        return False, ""

    def check_hash(self, file_path: Path) -> tuple[bool, str]:
        if not self.db.hash_blacklist:
            return False, ""
        try:
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            file_hash = sha256.hexdigest()
            if file_hash in self.db.hash_blacklist:
                return True, f"Hash match in blacklist: {file_hash[:16]}..."
        except (OSError, IOError):
            pass
        return False, ""

    def check_suspicious_extension(self, file_path: Path) -> tuple[bool, str]:
        name_lower = file_path.name.lower()
        for ext in self.db.suspicious_extensions:
            if name_lower.endswith(ext):
                return True, f"Suspicious extension: {ext}"
        return False, ""

    def check_double_extension(self, file_path: Path) -> tuple[bool, str]:
        name_lower = file_path.name.lower()
        for pattern in self.db.double_extension_patterns:
            if name_lower.endswith(pattern):
                return True, f"Double extension pattern: {pattern}"
        return False, ""

    def check_heuristic(self, file_path: Path, max_size_mb: int = 10) -> tuple[bool, str]:
        path_str = str(file_path)
        ext = file_path.suffix.lower()
        
        in_heuristic_folder = any(folder in path_str for folder in self.db.heuristic_folders)
        is_heuristic_ext = ext in self.db.heuristic_extensions
        
        if not (in_heuristic_folder and is_heuristic_ext):
            return False, ""
        
        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_size_mb:
                return False, ""
            
            if size_mb < 0.1:
                return True, f"Small executable in heuristic folder ({size_mb*1024:.1f}KB)"
        except (OSError, IOError):
            pass
        
        return False, ""

    def classify_threat(self, file_path: Path, max_size_mb: int = 10) -> tuple[ThreatType | None, str]:
        is_eicar, reason = self.check_eicar(file_path)
        if is_eicar:
            return ThreatType.TEST, reason
        
        is_hash, reason = self.check_hash(file_path)
        if is_hash:
            return ThreatType.KNOWN, reason
        
        is_suspicious, reason = self.check_suspicious_extension(file_path)
        if is_suspicious:
            return ThreatType.SUSPICIOUS, reason
        
        is_double, reason = self.check_double_extension(file_path)
        if is_double:
            return ThreatType.SUSPICIOUS, reason
        
        is_heuristic, reason = self.check_heuristic(file_path, max_size_mb)
        if is_heuristic:
            return ThreatType.HEURISTIC, reason
        
        return None, ""
