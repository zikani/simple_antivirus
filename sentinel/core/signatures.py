"""Signature detection and threat classification."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

from sentinel.core.constants import EICAR_STRING
from sentinel.core.models import ThreatType
from sentinel.core.signature_db import SignatureDatabase
from sentinel.utils.paths import signatures_path


# Legacy alias for backwards compatibility
SignatureDB = SignatureDatabase


class SignatureChecker:
    def __init__(self, db: SignatureDatabase):
        self.db = db
        self._scan_cache: dict = {}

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
        blacklist = {h.lower() for h in self.db.hash_blacklist}
        known_hashes = {
            category: {h.lower() for h in hashes}
            for category, hashes in self.db.known_malware_hashes.items()
        }
        if not blacklist and not any(known_hashes.values()):
            return False, ""
        try:
            md5 = hashlib.md5(usedforsecurity=False)
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    md5.update(chunk)
                    sha256.update(chunk)
            md5_hex = md5.hexdigest().lower()
            sha256_hex = sha256.hexdigest().lower()

            for file_hash in (sha256_hex, md5_hex):
                if file_hash in blacklist:
                    return True, f"Hash match in blacklist: {file_hash[:16]}..."
                for category, hashes in known_hashes.items():
                    if file_hash in hashes:
                        return True, f"Known {category} hash: {file_hash[:16]}..."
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

    def check_heuristic(
        self,
        file_path: Path,
        max_size_mb: int = 10,
        sensitivity: str = "medium",
    ) -> tuple[bool, str]:
        path_str = str(file_path)
        ext = file_path.suffix.lower()

        in_heuristic_folder = any(folder in path_str for folder in self.db.heuristic_folders)
        is_heuristic_ext = ext in self.db.heuristic_extensions

        if not (in_heuristic_folder and is_heuristic_ext):
            return False, ""

        threshold_mb = {"low": 0.05, "medium": 0.1, "high": 2.0}.get(sensitivity, 0.1)

        try:
            size_mb = file_path.stat().st_size / (1024 * 1024)
            if size_mb > max_size_mb:
                return False, ""

            if size_mb < threshold_mb:
                return True, f"Small executable in heuristic folder ({size_mb * 1024:.1f}KB)"
        except (OSError, IOError):
            pass

        return False, ""

    def check_behavioral_signature(self, file_path: Path) -> tuple[bool, str]:
        """Check file against behavioral signatures."""
        behavioral = self.db.behavioral_signatures

        suspicious_processes = behavioral.get("suspicious_process_names", [])
        file_name = file_path.name.lower()
        for proc_name in suspicious_processes:
            if proc_name.lower() in file_name:
                return True, f"Suspicious process name pattern: {proc_name}"

        return False, ""

    def check_yara(self, file_path: Path) -> tuple[bool, str]:
        """Check file against YARA rules."""
        if self.db.yara_rules is None:
            return False, ""

        try:
            matches = self.db.yara_rules.match(str(file_path))
            if matches:
                rule_names = ", ".join(match.rule for match in matches)
                return True, f"YARA rule match: {rule_names}"
        except Exception:
            pass

        return False, ""

    def get_file_priority(self, file_path: Path) -> str:
        """Get scan priority for a file based on its type."""
        ext = file_path.suffix.lower()
        priorities = self.db.file_type_priorities

        if ext in priorities.get("high", []):
            return "high"
        elif ext in priorities.get("medium", []):
            return "medium"
        elif ext in priorities.get("low", []):
            return "low"
        return "normal"

    def check_cache(self, file_path: Path) -> Optional[tuple[ThreatType, str]]:
        """Check if file has been scanned before (caching)."""
        try:
            stat = file_path.stat()
            cache_key = (str(file_path), stat.st_size, stat.st_mtime)
            return self._scan_cache.get(cache_key)
        except Exception:
            return None

    def update_cache(self, file_path: Path, result: tuple[ThreatType, str]) -> None:
        """Update scan cache for a file."""
        try:
            stat = file_path.stat()
            cache_key = (str(file_path), stat.st_size, stat.st_mtime)
            self._scan_cache[cache_key] = result

            if len(self._scan_cache) > 10000:
                keys_to_remove = list(self._scan_cache.keys())[:1000]
                for key in keys_to_remove:
                    del self._scan_cache[key]
        except Exception:
            pass

    def clear_cache(self) -> None:
        """Clear the scan cache."""
        self._scan_cache.clear()

    def classify_threat(
        self,
        file_path: Path,
        max_size_mb: int = 10,
        use_cache: bool = True,
        yara_enabled: bool = True,
        behavioral_enabled: bool = True,
        heuristic_sensitivity: str = "medium",
    ) -> tuple[ThreatType | None, str]:
        if use_cache:
            cached_result = self.check_cache(file_path)
            if cached_result:
                return cached_result

        is_eicar, reason = self.check_eicar(file_path)
        if is_eicar:
            result = (ThreatType.TEST, reason)
            if use_cache:
                self.update_cache(file_path, result)
            return result

        is_hash, reason = self.check_hash(file_path)
        if is_hash:
            result = (ThreatType.KNOWN, reason)
            if use_cache:
                self.update_cache(file_path, result)
            return result

        if yara_enabled:
            is_yara, reason = self.check_yara(file_path)
            if is_yara:
                result = (ThreatType.KNOWN, reason)
                if use_cache:
                    self.update_cache(file_path, result)
                return result

        if behavioral_enabled:
            is_behavioral, reason = self.check_behavioral_signature(file_path)
            if is_behavioral:
                result = (ThreatType.SUSPICIOUS, reason)
                if use_cache:
                    self.update_cache(file_path, result)
                return result

        is_suspicious, reason = self.check_suspicious_extension(file_path)
        if is_suspicious:
            result = (ThreatType.SUSPICIOUS, reason)
            if use_cache:
                self.update_cache(file_path, result)
            return result

        is_double, reason = self.check_double_extension(file_path)
        if is_double:
            result = (ThreatType.SUSPICIOUS, reason)
            if use_cache:
                self.update_cache(file_path, result)
            return result

        is_heuristic, reason = self.check_heuristic(
            file_path, max_size_mb, sensitivity=heuristic_sensitivity
        )
        if is_heuristic:
            result = (ThreatType.HEURISTIC, reason)
            if use_cache:
                self.update_cache(file_path, result)
            return result

        result = (None, "")
        if use_cache:
            self.update_cache(file_path, result)
        return result
