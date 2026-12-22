"""SQLite persistence layer."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Optional

from sentinel.core.models import LogEntry, QuarantineRecord, ScanHistoryRecord
from sentinel.utils.paths import database_path


class Database:
    def __init__(self):
        self.path = database_path()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_if_empty()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS activity_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time_str TEXT NOT NULL,
                tag TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                files_checked INTEGER NOT NULL,
                threats_found INTEGER NOT NULL,
                duration_seconds REAL NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                filename TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                reason TEXT NOT NULL,
                quarantined_at TEXT NOT NULL,
                sha256 TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS stats (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS performance_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cpu_percent REAL NOT NULL,
                memory_percent REAL NOT NULL,
                disk_percent REAL NOT NULL,
                health_status TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS firewall_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                description TEXT NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'ANY',
                port INTEGER,
                action TEXT NOT NULL DEFAULT 'BLOCK',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            """
        )
        cols = {row["name"] for row in cur.execute("PRAGMA table_info(quarantine)").fetchall()}
        if "sha256" not in cols:
            cur.execute("ALTER TABLE quarantine ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''")
        hist_cols = {row["name"] for row in cur.execute("PRAGMA table_info(scan_history)").fetchall()}
        if "completeness" not in hist_cols:
            cur.execute("ALTER TABLE scan_history ADD COLUMN completeness TEXT NOT NULL DEFAULT 'complete'")
        if "incomplete_files" not in hist_cols:
            cur.execute("ALTER TABLE scan_history ADD COLUMN incomplete_files INTEGER NOT NULL DEFAULT 0")
        if "incomplete_summary" not in hist_cols:
            cur.execute("ALTER TABLE scan_history ADD COLUMN incomplete_summary TEXT NOT NULL DEFAULT ''")
        self._conn.commit()

    def _seed_if_empty(self) -> None:
        cur = self._conn.cursor()
        for key in ("threats_blocked", "sites_blocked", "files_checked_total"):
            cur.execute(
                "INSERT OR IGNORE INTO stats (key, value) VALUES (?, 0)", (key,)
            )
        self._conn.commit()

    def add_log(self, time_str: str, tag: str, message: str) -> LogEntry:
        created_at = datetime.now()
        cur = self._conn.cursor()
        cur.execute(
            "INSERT INTO activity_log (time_str, tag, message, created_at) VALUES (?, ?, ?, ?)",
            (time_str, tag, message, created_at.isoformat()),
        )
        self._conn.commit()
        return LogEntry(cur.lastrowid, time_str, tag, message, created_at)

    def get_logs(self, limit: int = 50) -> list[LogEntry]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        rows = cur.fetchall()
        return [
            LogEntry(
                r["id"],
                r["time_str"],
                r["tag"],
                r["message"],
                datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    def add_scan_history(
        self,
        scan_type: str,
        files_checked: int,
        threats_found: int,
        duration_seconds: float,
        started_at: datetime,
        finished_at: datetime,
        completeness: str = "complete",
        incomplete_files: int = 0,
        incomplete_summary: str = "",
    ) -> int:
        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT INTO scan_history
            (scan_type, files_checked, threats_found, duration_seconds, started_at, finished_at,
             completeness, incomplete_files, incomplete_summary)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_type,
                files_checked,
                threats_found,
                duration_seconds,
                started_at.isoformat(),
                finished_at.isoformat(),
                completeness or "complete",
                int(incomplete_files),
                str(incomplete_summary or "")[:500],
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_scan_history(self, limit: int = 20) -> list[ScanHistoryRecord]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [
            ScanHistoryRecord(
                r["id"],
                r["scan_type"],
                r["files_checked"],
                r["threats_found"],
                r["duration_seconds"],
                datetime.fromisoformat(r["started_at"]),
                datetime.fromisoformat(r["finished_at"]),
                completeness=r["completeness"] if "completeness" in r.keys() else "complete",
                incomplete_files=int(r["incomplete_files"]) if "incomplete_files" in r.keys() else 0,
                incomplete_summary=r["incomplete_summary"] if "incomplete_summary" in r.keys() else "",
            )
            for r in cur.fetchall()
        ]

    def get_last_scan_display(self) -> str:
        cur = self._conn.cursor()
        cur.execute("SELECT finished_at FROM scan_history ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        if not row:
            return "Never"
        finished = datetime.fromisoformat(row["finished_at"])
        now = datetime.now()
        if finished.date() == now.date():
            return f"Today, {finished.strftime('%I:%M %p').lstrip('0')}"
        return finished.strftime("%b %d, %I:%M %p").lstrip("0")

    def add_quarantine_record(
        self,
        original_path: str,
        quarantine_path: str,
        filename: str,
        threat_type: str,
        reason: str,
        sha256: str = "",
    ) -> int:
        cur = self._conn.cursor()
        now = datetime.now()
        cur.execute(
            """
            INSERT INTO quarantine
            (original_path, quarantine_path, filename, threat_type, reason, quarantined_at, sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                original_path,
                quarantine_path,
                filename,
                threat_type,
                reason,
                now.isoformat(),
                sha256.lower(),
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_quarantine_records(self) -> list[QuarantineRecord]:
        cur = self._conn.cursor()
        cur.execute("SELECT * FROM quarantine ORDER BY id DESC")
        return [
            QuarantineRecord(
                r["id"],
                r["original_path"],
                r["quarantine_path"],
                r["filename"],
                r["threat_type"],
                r["reason"],
                datetime.fromisoformat(r["quarantined_at"]),
                r["sha256"] if "sha256" in r.keys() else "",
            )
            for r in cur.fetchall()
        ]

    def get_quarantine_count(self) -> int:
        cur = self._conn.cursor()
        cur.execute("SELECT COUNT(*) FROM quarantine")
        return cur.fetchone()[0]

    def get_quarantine_by_id(self, record_id: int) -> Optional[QuarantineRecord]:
        cur = self._conn.cursor()
        cur.execute("SELECT * FROM quarantine WHERE id = ?", (record_id,))
        r = cur.fetchone()
        if not r:
            return None
        return QuarantineRecord(
            r["id"],
            r["original_path"],
            r["quarantine_path"],
            r["filename"],
            r["threat_type"],
            r["reason"],
            datetime.fromisoformat(r["quarantined_at"]),
            r["sha256"] if "sha256" in r.keys() else "",
        )

    def delete_quarantine_record(self, record_id: int) -> None:
        cur = self._conn.cursor()
        cur.execute("DELETE FROM quarantine WHERE id = ?", (record_id,))
        self._conn.commit()

    def increment_stat(self, key: str, amount: int = 1) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT INTO stats (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = value + excluded.value
            """,
            (key, amount),
        )
        self._conn.commit()

    def get_stat(self, key: str) -> int:
        cur = self._conn.cursor()
        cur.execute("SELECT value FROM stats WHERE key = ?", (key,))
        row = cur.fetchone()
        return row[0] if row else 0

    def get_monthly_stats(self) -> dict[str, int | str]:
        scans = len(self.get_scan_history(limit=1000))
        threats = self.get_stat("threats_blocked")
        sites = self.get_stat("sites_blocked")
        files = self.get_stat("files_checked_total")
        history = self.get_scan_history(limit=100)
        avg = "—"
        if history:
            avg_secs = sum(h.duration_seconds for h in history) / len(history)
            mins = int(avg_secs // 60)
            secs = int(avg_secs % 60)
            avg = f"{mins}m {secs}s"
        return {
            "threats_blocked": threats,
            "sites_blocked": sites,
            "scans_completed": scans,
            "files_checked": self._format_count(files),
            "avg_scan_time": avg,
        }

    def add_performance_record(
        self,
        cpu_percent: float,
        memory_percent: float,
        disk_percent: float,
        health_status: str,
    ) -> int:
        """Add a performance history record."""
        cur = self._conn.cursor()
        now = datetime.now()
        cur.execute(
            """
            INSERT INTO performance_history
            (cpu_percent, memory_percent, disk_percent, health_status, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (cpu_percent, memory_percent, disk_percent, health_status, now.isoformat()),
        )
        self._conn.commit()
        return cur.lastrowid

    def get_performance_history(self, limit: int = 100) -> list[dict]:
        """Get performance history records."""
        cur = self._conn.cursor()
        cur.execute(
            "SELECT * FROM performance_history ORDER BY id DESC LIMIT ?",
            (limit,)
        )
        return [
            {
                "id": r["id"],
                "cpu_percent": r["cpu_percent"],
                "memory_percent": r["memory_percent"],
                "disk_percent": r["disk_percent"],
                "health_status": r["health_status"],
                "timestamp": datetime.fromisoformat(r["timestamp"]),
            }
            for r in cur.fetchall()
        ]

    def clear_logs(self) -> None:
        """Delete all activity log entries."""
        cur = self._conn.cursor()
        cur.execute("DELETE FROM activity_log")
        self._conn.commit()

    def get_firewall_rules(self) -> list[dict]:
        """Get all user-configured firewall rules."""
        cur = self._conn.cursor()
        cur.execute("SELECT * FROM firewall_rules ORDER BY id DESC")
        return [
            {
                "id": r["id"],
                "description": r["description"],
                "protocol": r["protocol"],
                "port": r["port"],
                "action": r["action"],
                "enabled": bool(r["enabled"]),
                "created_at": r["created_at"],
            }
            for r in cur.fetchall()
        ]

    def add_firewall_rule(
        self,
        description: str,
        protocol: str = "ANY",
        port: Optional[int] = None,
        action: str = "BLOCK",
        enabled: bool = True,
    ) -> int:
        """Add a firewall monitoring rule."""
        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT INTO firewall_rules (description, protocol, port, action, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                description,
                protocol.upper(),
                port,
                action.upper(),
                1 if enabled else 0,
                datetime.now().isoformat(),
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def toggle_firewall_rule(self, rule_id: int, enabled: bool) -> None:
        """Enable or disable a firewall rule."""
        cur = self._conn.cursor()
        cur.execute(
            "UPDATE firewall_rules SET enabled = ? WHERE id = ?",
            (1 if enabled else 0, rule_id),
        )
        self._conn.commit()

    def delete_firewall_rule(self, rule_id: int) -> None:
        """Delete a firewall rule."""
        cur = self._conn.cursor()
        cur.execute("DELETE FROM firewall_rules WHERE id = ?", (rule_id,))
        self._conn.commit()

    def vacuum(self) -> None:
        """Compact SQLite database storage."""
        self._conn.execute("VACUUM")

    @staticmethod
    def _format_count(n: int) -> str:
        if n >= 1_000_000:
            return f"{n / 1_000_000:.1f}M"
        if n >= 1_000:
            return f"{n / 1_000:.1f}K"
        return str(n)
