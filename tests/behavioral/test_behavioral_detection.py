"""Comprehensive tests for Priority 3 runtime behavioral detection subsystem."""

from __future__ import annotations

import time
from pathlib import Path

from sentinel.engine.behavioral import (
    BehavioralMonitorEngine,
    BehaviorCategory,
    BehaviorSeverity,
    FileActivityEvent,
    FilePersistenceEvent,
    NetworkEvent,
    ProcessEvent,
    RegistryModificationEvent,
)


def test_process_lineage_and_recovery_inhibition_detection():
    monitor = BehavioralMonitorEngine()
    parent_alerts = monitor.ingest_process_event(
        ProcessEvent(
            pid=1001,
            ppid=500,
            name="WINWORD.EXE",
            exe_path=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        )
    )
    assert parent_alerts == []

    child_alerts = monitor.ingest_process_event(
        ProcessEvent(
            pid=2044,
            ppid=1001,
            name="powershell.exe",
            exe_path=r"C:\Users\alice\AppData\Local\Temp\powershell.exe",
            cmdline="powershell -enc QQBBAD0APQA= & vssadmin delete shadows /all /quiet",
        )
    )
    rule_ids = {a.rule_id for a in child_alerts}
    assert "PROC_SUSPICIOUS_PARENT_SHELL" in rule_ids
    assert "PROC_SHADOW_COPY_INHIBITION" in rule_ids
    assert "PROC_ENCODED_OR_DOWNLOAD_STAGER" in rule_ids
    assert any(a.severity == BehaviorSeverity.CRITICAL for a in child_alerts)


def test_registry_and_filesystem_persistence_detection(tmp_path: Path):
    startup_dir = tmp_path / "autostart"
    startup_dir.mkdir()
    monitor = BehavioralMonitorEngine(watched_startup_dirs=[startup_dir])

    reg_alerts = monitor.ingest_registry_event(
        RegistryModificationEvent(
            key_path=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            value_name="UpdaterHelper",
            value_data=r"powershell -WindowStyle Hidden -File C:\Users\Public\run.ps1",
            pid=3310,
            process_name="reg.exe",
        )
    )
    assert len(reg_alerts) == 1
    assert reg_alerts[0].rule_id == "REG_AUTORUN_PERSISTENCE"
    assert reg_alerts[0].severity == BehaviorSeverity.HIGH

    ifeo_alerts = monitor.ingest_registry_event(
        RegistryModificationEvent(
            key_path=r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            value_name="Debugger",
            value_data=r"C:\Windows\System32\cmd.exe",
        )
    )
    assert ifeo_alerts[0].rule_id == "REG_IFEO_DEBUGGER_HIJACK"
    assert ifeo_alerts[0].severity == BehaviorSeverity.CRITICAL

    # Initial poll baselines directory cleanly; creating a new .desktop triggers alert
    assert monitor.run_poll_cycle() is not None
    (startup_dir / "backdoor.desktop").write_text("[Desktop Entry]\nExec=/tmp/evil\n")
    poll_alerts = monitor.run_poll_cycle()
    assert any(a.rule_id == "FILE_STARTUP_PERSISTENCE" for a in poll_alerts)


def test_ransomware_burst_entropy_renames_and_canary_tripwire():
    monitor = BehavioralMonitorEngine(canary_paths=[r"C:\Users\Public\canary_secret.docx"])

    # 1. Canary tripwire fires immediately
    canary_alerts = monitor.record_file_activity(
        FileActivityEvent(
            path=r"C:\Users\Public\canary_secret.docx",
            operation="modified",
            pid=8812,
            process_name="locker.exe",
            entropy=7.95,
        )
    )
    assert any(a.rule_id == "RANSOM_CANARY_TRIPWIRE" for a in canary_alerts)

    # 2. Mass high-entropy + ransomware extension rename burst
    t0 = time.monotonic()
    burst_alerts = []
    for idx in range(10):
        burst_alerts.extend(
            monitor.record_file_activity(
                FileActivityEvent(
                    path=f"C:/docs/report_{idx}.pdf",
                    dest_path=f"C:/docs/report_{idx}.pdf.locked",
                    operation="renamed",
                    pid=9001,
                    process_name="locker.exe",
                    entropy=7.92,
                    timestamp=t0 + idx * 0.05,
                )
            )
        )
    burst_alerts.extend(
        monitor.record_file_activity(
            FileActivityEvent(
                path="C:/docs/README_DECRYPT.txt",
                operation="created",
                pid=9001,
                process_name="locker.exe",
                timestamp=t0 + 0.6,
            )
        )
    )
    rule_ids = {a.rule_id for a in burst_alerts}
    assert "RANSOM_EXTENSION_MUTATION_BURST" in rule_ids
    assert "RANSOM_HIGH_ENTROPY_WRITE_BURST" in rule_ids
    assert "RANSOM_NOTE_CREATED" in rule_ids


def test_network_correlator_and_live_psutil_cycle():
    monitor = BehavioralMonitorEngine()
    monitor.ingest_process_event(
        ProcessEvent(
            pid=4242,
            ppid=1,
            name="beacon.exe",
            exe_path=r"C:\Users\alice\AppData\Local\Temp\beacon.exe",
        )
    )
    alerts = monitor.ingest_network_event(
        NetworkEvent(
            pid=4242,
            process_name="",
            remote_ip="198.51.100.44",
            remote_port=4444,
        )
    )
    rules = {a.rule_id for a in alerts}
    assert "NET_SUSPICIOUS_PORT" in rules
    assert "NET_TEMP_BINARY_BEACON" in rules
    assert all(a.category == BehaviorCategory.NETWORK_C2 for a in alerts)

    # Verify live psutil poll cycle runs safely without raising on restricted PIDs
    live_alerts = monitor.run_poll_cycle()
    assert isinstance(live_alerts, list)
    summary = monitor.summary()
    assert summary.poll_cycles >= 1
    assert summary.tracked_processes >= 1
