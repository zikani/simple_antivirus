"""Quarantine management compatibility adapter backed by RecoverableQuarantineService."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import Optional

from sentinel.core.database import Database
from sentinel.core.models import QuarantineRecord
from sentinel.engine.errors import QuarantineCollisionError, QuarantineError
from sentinel.engine.response.quarantine import (
    QuarantineEntry,
    RecoverableQuarantineService,
)
from sentinel.engine.response.recovery import reconcile_incomplete
from sentinel.engine.scanning.file_reader import compute_sha256_streaming
from sentinel.utils.paths import quarantine_dir

logger = logging.getLogger("sentinel.core.quarantine")


class QuarantineManager:
    """
    Desktop quarantine adapter wrapping RecoverableQuarantineService while enforcing
    verified metadata/hash integrity and explicit unverified recovery confirmation.
    """

    def __init__(self, db: Optional[Database]):
        self.db = db
        self._quarantine_path = quarantine_dir()
        self._service = RecoverableQuarantineService(self._quarantine_path)
        try:
            reconcile_incomplete(self._service)
        except Exception as exc:
            logger.warning("Startup quarantine reconciliation failed: %s", exc)

    def _find_entry_for_record(self, record: QuarantineRecord) -> Optional[QuarantineEntry]:
        for entry in self._service.list_entries(active_only=False):
            if entry.storage_path == record.quarantine_path:
                return entry
        return None

    def quarantine(
        self, file_path: str | Path, threat_type: str, reason: str
    ) -> Optional[QuarantineRecord]:
        source = Path(file_path)
        if not source.exists() or self.db is None:
            return None

        entry: Optional[QuarantineEntry] = None
        try:
            entry = self._service.isolate(
                source,
                verdict=threat_type,
                reason=reason,
                remove_source=True,
            )
            record_id = self.db.add_quarantine_record(
                original_path=entry.original_path,
                quarantine_path=entry.storage_path,
                filename=entry.filename,
                threat_type=threat_type,
                reason=reason,
                sha256=entry.sha256,
            )
            return self.db.get_quarantine_by_id(record_id)
        except (OSError, QuarantineError, shutil.Error) as exc:
            logger.warning("Quarantine failed for %s: %s", source, exc)
            if entry is not None:
                try:
                    self._service.restore(entry.entry_id, overwrite=True)
                except Exception as rollback_exc:
                    logger.error("Failed quarantine rollback for %s: %s", source, rollback_exc)
            return None

    def restore(self, record_id: int, *, overwrite: bool = False) -> bool:
        """
        Restore a quarantined file only after metadata HMAC and trusted SHA-256 verification.
        Unverified legacy artifacts lacking a trusted hash/index entry are refused by default.
        """
        if self.db is None:
            return False
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False

        entry = self._find_entry_for_record(record)
        if entry is not None:
            try:
                self._service.restore(entry.entry_id, overwrite=overwrite)
                self.db.delete_quarantine_record(record_id)
                return True
            except QuarantineCollisionError as exc:
                logger.warning("Restore collision blocked: %s", exc)
                return False
            except (OSError, QuarantineError) as exc:
                logger.warning("Verified restore failed for record %s: %s", record_id, exc)
                return False

        # Legacy records without a verified index entry must carry a trusted SHA-256
        # and match the stored plaintext artifact inside the vault.
        quarantine_path = Path(record.quarantine_path)
        original_path = Path(record.original_path)
        try:
            self._service._assert_inside_vault(quarantine_path)
        except Exception as exc:
            logger.warning("Blocked legacy restore escaping vault (%s): %s", quarantine_path, exc)
            return False

        if not quarantine_path.exists() or not quarantine_path.is_file() or quarantine_path.is_symlink():
            return False
        if original_path.is_symlink():
            logger.warning("Blocked legacy restore over symlink destination: %s", original_path)
            return False
        if original_path.exists() and not overwrite:
            return False

        expected_sha = (record.sha256 or "").strip().lower()
        if len(expected_sha) != 64:
            logger.warning(
                "Refusing unverified legacy restore for record %s without trusted SHA-256; "
                "use restore_unverified(..., allow_unverified=True) for explicit recovery.",
                record_id,
            )
            return False

        try:
            with open(quarantine_path, "rb") as chk:
                if chk.read(9) == b"SENTQUAR1":
                    logger.warning("Blocked unauthenticated restore of encrypted artifact: %s", quarantine_path)
                    return False
            actual_sha, _ = compute_sha256_streaming(quarantine_path)
            if actual_sha.lower() != expected_sha:
                logger.warning(
                    "Legacy restore SHA-256 mismatch for %s (%s != %s)",
                    quarantine_path,
                    actual_sha,
                    expected_sha,
                )
                return False
            original_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(quarantine_path, original_path)
            self.db.delete_quarantine_record(record_id)
            return True
        except OSError as exc:
            logger.warning("Verified legacy restore failed for %s: %s", record_id, exc)
            return False

    def restore_unverified(
        self,
        record_id: int,
        *,
        allow_unverified: bool = False,
        overwrite: bool = False,
        destination_override: Optional[Path] = None,
    ) -> bool:
        """Explicit recovery mode for quarantined records lacking trusted metadata/hash verification."""
        if not allow_unverified or self.db is None:
            return False
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False

        entry = self._find_entry_for_record(record)
        if entry is not None:
            try:
                self._service.restore_unverified(
                    entry.entry_id,
                    allow_unverified=True,
                    overwrite=overwrite,
                    destination_override=destination_override,
                )
                self.db.delete_quarantine_record(record_id)
                return True
            except (OSError, QuarantineError) as exc:
                logger.warning("Unverified recovery failed for record %s: %s", record_id, exc)
                return False

        quarantine_path = Path(record.quarantine_path)
        original_path = Path(destination_override) if destination_override else Path(record.original_path)
        try:
            self._service._assert_inside_vault(quarantine_path)
        except Exception as exc:
            logger.warning("Blocked unverified recovery escaping vault (%s): %s", quarantine_path, exc)
            return False
        if not quarantine_path.exists() or not quarantine_path.is_file() or quarantine_path.is_symlink():
            return False
        if original_path.is_symlink():
            return False
        if original_path.exists() and not overwrite:
            return False
        try:
            with open(quarantine_path, "rb") as chk:
                if chk.read(9) == b"SENTQUAR1":
                    return False
            original_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(quarantine_path, original_path)
            self.db.delete_quarantine_record(record_id)
            return True
        except OSError:
            return False

    def delete_permanently(self, record_id: int) -> bool:
        if self.db is None:
            return False
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False

        entry = self._find_entry_for_record(record)
        if entry is not None:
            try:
                self._service.delete(entry.entry_id, confirmed=True)
                self.db.delete_quarantine_record(record_id)
                return True
            except (OSError, QuarantineError) as exc:
                logger.warning("Permanent delete failed for record %s: %s", record_id, exc)
                return False

        quarantine_path = Path(record.quarantine_path)
        try:
            self._service._assert_inside_vault(quarantine_path)
        except Exception as exc:
            logger.warning("Blocked legacy delete escaping vault (%s): %s", quarantine_path, exc)
            return False
        try:
            if quarantine_path.exists() and not quarantine_path.is_symlink() and quarantine_path.is_file():
                quarantine_path.unlink()
            self.db.delete_quarantine_record(record_id)
            return True
        except OSError:
            return False

    def sync_from_authoritative(self) -> int:
        """
        Reconcile the desktop SQLite projection against the authoritative
        RecoverableQuarantineService vault index (CLI/REST additions, restores, deletions).
        Preserves unindexed legacy records so explicit recovery tests/flows remain intact.
        """
        if self.db is None:
            return 0
        try:
            entries = self._service.list_entries(active_only=False)
        except Exception as exc:
            logger.debug("Quarantine vault sync skipped: %s", exc)
            return 0

        existing_records = self.db.get_quarantine_records()
        by_storage = {rec.quarantine_path: rec for rec in existing_records}
        changes = 0

        for entry in entries:
            is_active = entry.state.value in ("pending", "stored", "verified", "restore_pending")
            rec = by_storage.get(entry.storage_path)
            if is_active and rec is None:
                self.db.add_quarantine_record(
                    original_path=entry.original_path,
                    quarantine_path=entry.storage_path,
                    filename=entry.filename,
                    threat_type=entry.verdict or "KnownThreat",
                    reason=entry.reason or "Isolated in quarantine vault",
                    sha256=entry.sha256,
                )
                changes += 1
            elif not is_active and rec is not None:
                self.db.delete_quarantine_record(rec.id)
                changes += 1
        return changes

    def is_restore_eligible(self, record_id: int) -> tuple[bool, str]:
        if self.db is None:
            return False, "Quarantine database unavailable."
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False, f"Quarantine record not found: {record_id}"
        entry = self._find_entry_for_record(record)
        if entry is not None:
            return self._service.is_restore_eligible(entry.entry_id)
        expected_sha = (record.sha256 or "").strip().lower()
        if len(expected_sha) != 64:
            return False, "Legacy record lacks trusted SHA-256; requires explicit unverified recovery."
        return True, "Legacy record carries trusted SHA-256."

    def get_record_inspection(self, record_id: int) -> dict[str, str | bool]:
        """Return enriched integrity, detection source, hash, and restore-eligibility metadata."""
        if self.db is None:
            return {
                "filename": "",
                "original_path": "",
                "sha256": "",
                "detection_source": "unknown",
                "integrity_status": "Quarantine database unavailable",
                "restore_eligible": False,
                "eligibility_reason": "Quarantine database unavailable.",
            }
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return {
                "filename": "",
                "original_path": "",
                "sha256": "",
                "detection_source": "unknown",
                "integrity_status": "Record not found",
                "restore_eligible": False,
                "eligibility_reason": f"Quarantine record not found: {record_id}",
            }

        entry = self._find_entry_for_record(record)
        eligible, reason = self.is_restore_eligible(record_id)
        sha_hex = (entry.sha256 if entry and entry.sha256 else record.sha256 or "").strip().lower()
        source_label = record.threat_type or "Detected Threat"
        if entry is not None and entry.evidence:
            ev0 = entry.evidence[0]
            eng = str(ev0.get("engine") or ev0.get("source") or "").strip()
            ident = str(ev0.get("identifier") or "").strip()
            if eng and ident:
                source_label = f"{record.threat_type} ({eng}: {ident})"
            elif eng:
                source_label = f"{record.threat_type} ({eng})"

        if entry is not None:
            integrity = "Verified (AEAD + HMAC + SHA-256)" if eligible else f"Ineligible ({entry.state.value})"
        elif len(sha_hex) == 64:
            integrity = "Legacy SHA-256 verified" if eligible else "Legacy mismatch"
        else:
            integrity = "Unverified legacy"

        return {
            "filename": record.filename,
            "original_path": record.original_path,
            "sha256": sha_hex,
            "detection_source": source_label,
            "integrity_status": integrity,
            "restore_eligible": bool(eligible),
            "eligibility_reason": str(reason),
        }

    def verify_record_integrity(self, record_id: int) -> dict[str, object]:
        """Run a live cryptographic integrity and restore-eligibility check for one record."""
        info = self.get_record_inspection(record_id)
        if self.db is None:
            return {**info, "integrity_ok": False, "category": "corrupted"}
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return {**info, "integrity_ok": False, "category": "corrupted"}
        entry = self._find_entry_for_record(record)
        if entry is not None:
            try:
                ok = bool(self._service.verify_entry_integrity(entry.entry_id))
            except Exception as exc:
                return {
                    **info,
                    "integrity_ok": False,
                    "restore_eligible": False,
                    "integrity_status": "Integrity check failed",
                    "eligibility_reason": str(exc),
                    "category": "corrupted",
                }
            eligible, reason = self._service.is_restore_eligible(entry.entry_id)
            if ok and eligible:
                return {
                    **info,
                    "integrity_ok": True,
                    "restore_eligible": True,
                    "integrity_status": "Verified (AEAD + HMAC + SHA-256)",
                    "eligibility_reason": str(reason),
                    "category": "verified",
                }
            status_label = "Corrupt / tampered" if not ok else f"Ineligible ({entry.state.value})"
            return {
                **info,
                "integrity_ok": ok,
                "restore_eligible": False,
                "integrity_status": status_label,
                "eligibility_reason": str(reason) if ok else "Cryptographic vault integrity verification failed.",
                "category": "corrupted" if not ok else "ineligible",
            }
        sha_hex = (record.sha256 or "").strip().lower()
        if len(sha_hex) == 64:
            return {**info, "integrity_ok": True, "category": "legacy"}
        return {**info, "integrity_ok": False, "category": "legacy"}

    def verify_all_integrity(self) -> dict[str, object]:
        """Audit every quarantine record and summarize integrity and restore eligibility."""
        records = self.get_all_records()
        counts = {
            "total": len(records),
            "verified": 0,
            "legacy": 0,
            "ineligible": 0,
            "corrupted": 0,
        }
        details: list[dict[str, object]] = []
        for rec in records:
            res = self.verify_record_integrity(rec.id)
            cat = str(res.get("category") or "corrupted")
            if cat in counts:
                counts[cat] += 1
            else:
                counts["corrupted"] += 1
            details.append({"id": rec.id, **res})
        return {**counts, "details": details}

    def get_all_records(self) -> list[QuarantineRecord]:
        if not self.db:
            return []
        self.sync_from_authoritative()
        return self.db.get_quarantine_records()

    def get_count(self) -> int:
        if not self.db:
            return 0
        self.sync_from_authoritative()
        return self.db.get_quarantine_count()

    def get_record(self, record_id: int) -> Optional[QuarantineRecord]:
        return self.db.get_quarantine_by_id(record_id) if self.db else None
