"""Quarantine management for isolating threats."""

from __future__ import annotations

import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from sentinel.core.database import Database
from sentinel.core.models import QuarantineRecord
from sentinel.utils.paths import quarantine_dir


class QuarantineManager:
    def __init__(self, db: Database):
        self.db = db
        self._quarantine_path = quarantine_dir()

    def quarantine(self, file_path: str | Path, threat_type: str, reason: str) -> Optional[QuarantineRecord]:
        source = Path(file_path)
        if not source.exists():
            return None
        
        try:
            quarantine_filename = f"{uuid.uuid4()}{source.suffix}"
            quarantine_path = self._quarantine_path / quarantine_filename
            
            shutil.move(str(source), str(quarantine_path))
            
            record_id = self.db.add_quarantine_record(
                original_path=str(source),
                quarantine_path=str(quarantine_path),
                filename=source.name,
                threat_type=threat_type,
                reason=reason,
            )
            
            return self.db.get_quarantine_by_id(record_id)
        except (OSError, IOError, shutil.Error):
            return None

    def restore(self, record_id: int) -> bool:
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False
        
        quarantine_path = Path(record.quarantine_path)
        original_path = Path(record.original_path)
        
        if not quarantine_path.exists():
            return False
        
        try:
            original_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(quarantine_path), str(original_path))
            self.db.delete_quarantine_record(record_id)
            return True
        except (OSError, IOError, shutil.Error):
            return False

    def delete_permanently(self, record_id: int) -> bool:
        record = self.db.get_quarantine_by_id(record_id)
        if not record:
            return False
        
        quarantine_path = Path(record.quarantine_path)
        
        try:
            if quarantine_path.exists():
                quarantine_path.unlink()
            self.db.delete_quarantine_record(record_id)
            return True
        except (OSError, IOError):
            return False

    def get_all_records(self) -> list[QuarantineRecord]:
        return self.db.get_quarantine_records()

    def get_count(self) -> int:
        return self.db.get_quarantine_count()

    def get_record(self, record_id: int) -> Optional[QuarantineRecord]:
        return self.db.get_quarantine_by_id(record_id)
