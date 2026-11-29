"""Quarantine management compatibility adapter backed by RecoverableQuarantineService."""

from __future__ import annotations

import logging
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
from sentinel.utils.paths import quarantine_dir

logger = logging.getLogger("sentinel.core.quarantine")


class QuarantineManager:
    """
    Desktop quarantine adapter wrapping RecoverableQuarantineService while preserving
    the sentinel.db quarantine table and QuarantineRecord API for UI callers.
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
            )
            return self.db.get_quarantine_by_id(record_id)
        except (OSError, QuarantineError, shutil.Error) as exc:
            logger.warning("Quarantine failed for %s: %s", source, exc)
            # Roll back service isolation if app DB write failed after isolation
            if entry is not None:
                try:
                    self._service.restore(entry.entry_id, overwrite=True)
                except Exception as rollback_exc:
                    logger.error("Failed quarantine rollback for %s: %s", source, rollback_exc)
            return None

    def restore(self, record_id: int, *, overwrite: bool = False) -> bool:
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
                logger.warning("Restore failed for record %s: %s", record_id, exc)
                return False

        # Fallback for legacy pre-existing unencrypted records created prior to engine upgrade
        quarantine_path = Path(record.quarantine_path)
        original_path = Path(record.original_path)
        if not quarantine_path.exists():
            return False
        if original_path.exists() and not overwrite:
            return False
        try:
            original_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(quarantine_path), str(original_path))
            self.db.delete_quarantine_record(record_id)
            return True
        except (OSError, shutil.Error):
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
            if quarantine_path.exists():
                quarantine_path.unlink()
            self.db.delete_quarantine_record(record_id)
            return True
        except OSError:
            return False

    def get_all_records(self) -> list[QuarantineRecord]:
        return self.db.get_quarantine_records() if self.db else []

    def get_count(self) -> int:
        return self.db.get_quarantine_count() if self.db else 0

    def get_record(self, record_id: int) -> Optional[QuarantineRecord]:
        return self.db.get_quarantine_by_id(record_id) if self.db else None
