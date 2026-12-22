"""Bounded background scan job manager and threat history store for Sentinel daemon."""

from __future__ import annotations

import logging
import queue
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import (
    CancellationToken,
    ScanProfile,
    ScanProgress,
    ScanRequest,
)

logger = logging.getLogger("sentinel.service.jobs")


class QueueFullError(RuntimeError):
    """Raised when the bounded daemon scan queue is saturated."""


class ScanJobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class ScanJob:
    scan_id: str
    target: str
    profile: str
    status: ScanJobStatus
    created_at: str
    use_cache: bool = True
    scan_archives: bool = True
    yara_enabled: bool = True
    max_workers: int = 4
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    processed: int = 0
    percent: int = 0
    current_file: str = ""
    summary: Optional[dict[str, Any]] = None
    inspection_complete: Optional[bool] = None
    completeness: Optional[str] = None
    incomplete_reasons: dict[str, int] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    cancellation_token: CancellationToken = field(default_factory=CancellationToken, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "profile": self.profile,
            "status": self.status.value,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": {
                "processed": self.processed,
                "percent": self.percent,
                "current_file": self.current_file,
            },
            "inspection_complete": self.inspection_complete,
            "completeness": self.completeness,
            "incomplete_reasons": dict(self.incomplete_reasons),
            "summary": self.summary,
            "findings": list(self.findings),
            "error": self.error,
        }


class ScanJobManager:
    """Thread-safe bounded scan queue and threat history collector backed by SentinelEngine."""

    def __init__(
        self,
        engine: SentinelEngine,
        *,
        max_queued: int = 8,
        max_history: int = 64,
    ) -> None:
        self.engine = engine
        self.max_queued = max(1, int(max_queued))
        self.max_history = max(4, int(max_history))
        self._lock = threading.RLock()
        self._jobs: dict[str, ScanJob] = {}
        self._job_order: list[str] = []
        self._threats: list[dict[str, Any]] = []
        self._queue: queue.Queue[Optional[str]] = queue.Queue()
        self._closed = False
        self._worker = threading.Thread(
            target=self._worker_loop,
            name="sentinel-daemon-scan-worker",
            daemon=True,
        )
        self._worker.start()

    def submit(
        self,
        *,
        target: Path,
        profile: ScanProfile = ScanProfile.STANDARD,
        use_cache: bool = True,
        scan_archives: bool = True,
        yara_enabled: bool = True,
        max_workers: int = 4,
    ) -> ScanJob:
        with self._lock:
            if self._closed:
                raise RuntimeError("ScanJobManager has been shut down.")
            queued_count = sum(
                1 for j in self._jobs.values() if j.status == ScanJobStatus.QUEUED
            )
            if queued_count >= self.max_queued:
                raise QueueFullError(
                    f"Scan queue limit reached ({self.max_queued} queued jobs)."
                )
            scan_id = f"scan_{uuid.uuid4().hex[:12]}"
            clamped_workers = max(1, min(16, int(max_workers)))
            job = ScanJob(
                scan_id=scan_id,
                target=str(target),
                profile=profile.value,
                status=ScanJobStatus.QUEUED,
                created_at=datetime.now(timezone.utc).isoformat(),
                use_cache=use_cache,
                scan_archives=scan_archives,
                yara_enabled=yara_enabled,
                max_workers=clamped_workers,
            )
            self._jobs[scan_id] = job
            self._job_order.append(scan_id)
            while len(self._job_order) > self.max_history:
                oldest = self._job_order.pop(0)
                old_job = self._jobs.get(oldest)
                if old_job and old_job.status in (
                    ScanJobStatus.COMPLETED,
                    ScanJobStatus.CANCELLED,
                    ScanJobStatus.FAILED,
                ):
                    self._jobs.pop(oldest, None)
            self._queue.put(scan_id)
            return job

    def get(self, scan_id: str) -> Optional[ScanJob]:
        with self._lock:
            return self._jobs.get(scan_id)

    def cancel(self, scan_id: str) -> Optional[ScanJob]:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return None
            job.cancellation_token.cancel()
            if job.status == ScanJobStatus.QUEUED:
                job.status = ScanJobStatus.CANCELLED
                job.inspection_complete = False
                job.completeness = "cancelled"
                job.incomplete_reasons = {"scan_cancelled": 1}
                job.finished_at = datetime.now(timezone.utc).isoformat()
            return job

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self._jobs[sid].to_dict()
                for sid in reversed(self._job_order)
                if sid in self._jobs
            ]

    def list_threats(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(reversed(self._threats[-max(1, limit) :]))

    def queue_depth(self) -> int:
        with self._lock:
            return sum(
                1
                for j in self._jobs.values()
                if j.status in (ScanJobStatus.QUEUED, ScanJobStatus.RUNNING)
            )

    def _worker_loop(self) -> None:
        while not self._closed:
            scan_id = self._queue.get()
            if scan_id is None:
                self._queue.task_done()
                return
            try:
                self._execute_job(scan_id)
            finally:
                self._queue.task_done()

    def _execute_job(self, scan_id: str) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None or job.status == ScanJobStatus.CANCELLED:
                return
            if job.cancellation_token.is_cancelled:
                job.status = ScanJobStatus.CANCELLED
                job.inspection_complete = False
                job.completeness = "cancelled"
                job.incomplete_reasons = {"scan_cancelled": 1}
                job.finished_at = datetime.now(timezone.utc).isoformat()
                return
            job.status = ScanJobStatus.RUNNING
            job.started_at = datetime.now(timezone.utc).isoformat()

        def on_progress(prog: ScanProgress) -> None:
            with self._lock:
                job.processed = prog.processed
                job.percent = prog.percent
                job.current_file = prog.current_file

        try:
            req = ScanRequest(
                target=Path(job.target),
                profile=ScanProfile(job.profile),
                use_cache=job.use_cache,
                scan_archives=job.scan_archives,
                yara_enabled=job.yara_enabled,
                max_workers=job.max_workers,
                cancellation_token=job.cancellation_token,
            )
            result = self.engine.scan(req, progress_callback=on_progress)
            findings = [
                f.to_dict()
                for f in result.files
                if f.verdict.value != "clean" or not f.inspection_complete
            ]
            threats_only = [
                {
                    "scan_id": scan_id,
                    "path": str(f.path),
                    "status": f.status.value,
                    "verdict": f.verdict.value,
                    "sha256": f.sha256,
                    "reason": f.reason,
                    "detected_at": result.finished_at.isoformat(),
                }
                for f in result.files
                if f.verdict.value in ("malicious", "suspicious", "test_artifact")
            ]
            with self._lock:
                job.summary = result.summary.to_dict()
                job.inspection_complete = bool(result.summary.inspection_complete and not result.cancelled)
                job.completeness = "cancelled" if result.cancelled else result.summary.completeness.value
                reasons = dict(getattr(result.summary, "incomplete_reason_counts", {}) or {})
                if result.cancelled and not reasons:
                    reasons["scan_cancelled"] = 1
                job.incomplete_reasons = reasons
                job.findings = findings
                job.finished_at = result.finished_at.isoformat()
                job.percent = 100
                job.status = (
                    ScanJobStatus.CANCELLED if result.cancelled else ScanJobStatus.COMPLETED
                )
                if threats_only:
                    self._threats.extend(threats_only)
                    if len(self._threats) > 500:
                        self._threats = self._threats[-500:]
        except Exception as exc:
            logger.exception("Daemon scan job %s failed", scan_id)
            with self._lock:
                job.status = ScanJobStatus.FAILED
                job.inspection_complete = False
                job.completeness = "failed"
                job.incomplete_reasons = {"scan_failed": 1}
                job.error = str(exc)
                job.finished_at = datetime.now(timezone.utc).isoformat()

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for j in self._jobs.values():
                j.cancellation_token.cancel()
        self._queue.put(None)
        if self._worker.is_alive():
            self._worker.join(timeout=3.0)
