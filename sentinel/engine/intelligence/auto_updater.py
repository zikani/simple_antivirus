"""Automated background & on-demand signed definition update scheduler."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import threading
import time
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sentinel.engine.errors import RollbackProtectionError, UpdateError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.updater import DefinitionUpdater, UpdateResult


@dataclass(frozen=True)
class AutoUpdateStatus:
    """Operational telemetry snapshot of AutomatedDefinitionUpdater."""

    running: bool
    feed_url: Optional[str]
    local_manifest_dir: Optional[str]
    last_attempt_at: Optional[str]
    last_success_at: Optional[str]
    active_version: str
    consecutive_failures: int
    last_error: Optional[str]
    updates_applied: int


class AutomatedDefinitionUpdater:
    """
    Coordinates scheduled or triggered signed definition updates with exponential backoff,
    LKG rollback recovery, and automatic reload notification into SentinelEngine.
    """

    def __init__(
        self,
        store: DefinitionStore,
        *,
        public_key: Optional[Ed25519PublicKey] = None,
        trusted_keys: Optional[dict[str, Ed25519PublicKey]] = None,
        revoked_key_ids: Optional[set[str]] = None,
        hmac_secret: Optional[bytes] = None,
        feed_url: Optional[str] = None,
        local_manifest_dir: Optional[Path] = None,
        backup_dir: Optional[Path] = None,
        allow_rollback: bool = False,
        interval_seconds: float = 3600.0,
        max_backoff_seconds: float = 900.0,
        on_updated: Optional[Callable[[UpdateResult], None]] = None,
        updater: Optional[DefinitionUpdater] = None,
    ) -> None:
        self.store = store
        self.updater = updater or DefinitionUpdater(
            store,
            public_key=public_key,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            hmac_secret=hmac_secret,
            backup_dir=backup_dir,
        )
        self.feed_url = feed_url.strip() if feed_url else None
        self.local_manifest_dir = Path(local_manifest_dir) if local_manifest_dir else None
        self.allow_rollback = bool(allow_rollback)
        self.interval_seconds = max(1.0, float(interval_seconds))
        self.max_backoff_seconds = max(5.0, float(max_backoff_seconds))
        self.on_updated = on_updated

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_attempt_at: Optional[str] = None
        self._last_success_at: Optional[str] = None
        self._consecutive_failures = 0
        self._last_error: Optional[str] = None
        self._updates_applied = 0

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="sentinel-def-auto-updater",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.check_now()
                wait_for = self.interval_seconds
            except Exception:
                with self._lock:
                    failures = max(1, self._consecutive_failures)
                wait_for = min(self.max_backoff_seconds, 5.0 * (2 ** min(failures - 1, 6)))
            if self._stop_event.wait(wait_for):
                break

    def _select_latest_local_manifest(self) -> Optional[Path]:
        if self.local_manifest_dir is None or not self.local_manifest_dir.is_dir():
            return None
        candidates = sorted(
            (p for p in self.local_manifest_dir.glob("*.json") if p.is_file()),
            key=lambda p: p.name,
            reverse=True,
        )
        return candidates[0] if candidates else None

    def check_now(
        self, *, session: Optional[Any] = None, verify_only: bool = False
    ) -> Optional[UpdateResult]:
        """Run a single immediate definition check & signed update cycle."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._last_attempt_at = now_iso

        try:
            result: Optional[UpdateResult] = None
            if self.feed_url:
                if verify_only:
                    manifest = self.updater.fetch_manifest(self.feed_url, session=session)
                    summary = self.updater.verify_manifest(
                        manifest, allow_rollback=self.allow_rollback
                    )
                    return UpdateResult(
                        success=True,
                        previous_version=str(summary["previous_version"]),
                        active_version=str(summary["target_version"]),
                        entries_applied=0,
                        yara_rules_applied=0,
                        source=self.feed_url,
                        message="Manifest verified (verify-only mode; not applied)",
                    )
                result = self.updater.fetch_and_apply(
                    self.feed_url, allow_rollback=self.allow_rollback, session=session
                )
            else:
                local_file = self._select_latest_local_manifest()
                if local_file is None:
                    return None
                if verify_only:
                    summary = self.updater.verify_manifest_file(
                        local_file, allow_rollback=self.allow_rollback
                    )
                    return UpdateResult(
                        success=True,
                        previous_version=str(summary["previous_version"]),
                        active_version=str(summary["target_version"]),
                        entries_applied=0,
                        yara_rules_applied=0,
                        source=str(local_file),
                        message="Manifest verified (verify-only mode; not applied)",
                    )
                result = self.updater.apply_manifest_file(
                    local_file, allow_rollback=self.allow_rollback
                )

            if result is not None and self.on_updated is not None:
                try:
                    self.on_updated(result)
                except Exception as cb_exc:
                    # Roll back cleanly if post-update detector reload fails verification
                    self.updater.restore_last_known_good()
                    raise UpdateError(
                        f"Post-update detector reload failed; rolled back to LKG: {cb_exc}"
                    ) from cb_exc

            with self._lock:
                self._last_success_at = datetime.now(timezone.utc).isoformat()
                self._consecutive_failures = 0
                self._last_error = None
                self._updates_applied += 1
            return result
        except RollbackProtectionError as exc:
            # Already on same or newer version; record cleanly without triggering LKG failure storm
            with self._lock:
                self._last_error = str(exc)
            return None
        except Exception as exc:
            with self._lock:
                self._consecutive_failures += 1
                self._last_error = str(exc)
            raise

    def get_status(self) -> AutoUpdateStatus:
        with self._lock:
            running = bool(self._thread is not None and self._thread.is_alive())
            return AutoUpdateStatus(
                running=running,
                feed_url=self.feed_url,
                local_manifest_dir=str(self.local_manifest_dir) if self.local_manifest_dir else None,
                last_attempt_at=self._last_attempt_at,
                last_success_at=self._last_success_at,
                active_version=self.store.version,
                consecutive_failures=self._consecutive_failures,
                last_error=self._last_error,
                updates_applied=self._updates_applied,
            )
