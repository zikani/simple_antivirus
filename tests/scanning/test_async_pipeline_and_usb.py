"""Tests for async batch mmap scanning, magic-byte gating, buffer scans, and USB monitoring."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import threading
import time
from pathlib import Path

from sentinel.cli.main import EXIT_CLEAN, EXIT_THREAT, main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import EICAR_STRING
from sentinel.engine.detection.base import FileContext
from sentinel.engine.detection.elf_analyzer import ELFStaticAnalyzer
from sentinel.engine.detection.static_analyzer import PEStaticAnalyzer
from sentinel.engine.models import CancellationToken, FileOutcome, ScanProfile, ScanRequest
from sentinel.engine.orchestrator import _detector_applies
from sentinel.engine.scanning.file_reader import MMAP_THRESHOLD, read_snapshot_for_scan
from sentinel.engine.scanning.usb_monitor import (
    USBDeviceInfo,
    USBMassStorageDaemon,
    USBScanEvent,
    USBScanPolicy,
)
from sentinel.engine.scanning.workers import run_async_batch_pipeline
from sentinel.service.server import SentinelLocalService


def test_async_batch_pipeline_decoupled_and_cancellable() -> None:
    items = list(range(25))
    io_threads: set[str] = set()
    cpu_threads: set[str] = set()

    def _prefetch(x: int) -> tuple[int, str]:
        io_threads.add(threading.current_thread().name)
        return x, f"snap-{x}"

    def _inspect(prep: tuple[int, str]) -> int:
        cpu_threads.add(threading.current_thread().name)
        return prep[0] * 2

    out = list(
        run_async_batch_pipeline(
            items,
            _prefetch,
            _inspect,
            max_workers=3,
            io_workers=2,
            batch_size=6,
            low_priority=True,
        )
    )
    assert sorted(out) == [x * 2 for x in items]
    assert any("sentinel-io" in name for name in io_threads)
    assert any("sentinel-cpu" in name for name in cpu_threads)

    token = CancellationToken()
    token.cancel()
    cancelled = list(
        run_async_batch_pipeline(
            range(100),
            _prefetch,
            _inspect,
            batch_size=5,
            cancellation_token=token,
        )
    )
    assert cancelled == []


def test_mmap_snapshot_reader_for_large_file(tmp_path: Path) -> None:
    large = tmp_path / "large_blob.bin"
    payload = (b"SENTINEL_MMAP_TEST_" * ((MMAP_THRESHOLD // 19) + 4096))[: MMAP_THRESHOLD + 65536]
    large.write_bytes(payload)

    snap = read_snapshot_for_scan(large)
    assert snap.identity_verified is True
    assert snap.size_bytes == len(payload)
    assert snap.sha256 == hashlib.sha256(payload).hexdigest().lower()
    assert snap.header == payload[:8192]
    assert snap.content == payload
    assert snap.content_complete is True


def test_magic_byte_detector_gating_and_scan_buffer(tmp_path: Path) -> None:
    txt_ctx = FileContext(
        path=tmp_path / "note.txt",
        file_type="text",
        size_bytes=16,
        header=b"plain text note\n",
    )
    mz_ctx = FileContext(
        path=tmp_path / "app.exe",
        file_type="pe_executable",
        size_bytes=128,
        header=b"MZ\x90\x00" + b"\x00" * 60,
    )
    elf_ctx = FileContext(
        path=tmp_path / "daemon",
        file_type="elf_binary",
        size_bytes=128,
        header=b"\x7fELF\x02\x01\x01",
    )

    pe_det = PEStaticAnalyzer()
    elf_det = ELFStaticAnalyzer()
    assert _detector_applies(pe_det, txt_ctx) is False
    assert _detector_applies(pe_det, mz_ctx) is True
    assert _detector_applies(elf_det, mz_ctx) is False
    assert _detector_applies(elf_det, elf_ctx) is True

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    try:
        benign = engine.scan_buffer(b"Write-Output 'ok'", filename="ok.ps1", source="unit")
        assert benign.status == FileOutcome.CLEAN
        assert benign.inspection_complete is True

        eicar = engine.scan_buffer(EICAR_STRING, filename="eicar.com", source="unit")
        assert eicar.status == FileOutcome.TEST_ARTIFACT
        assert any("EICAR" in e.identifier for e in eicar.evidence)
    finally:
        engine.shutdown()


def test_usb_mass_storage_daemon_auto_scan_badusb_and_allowlist(tmp_path: Path) -> None:
    usb_mount = tmp_path / "usb_drive"
    usb_mount.mkdir()
    (usb_mount / "readme.txt").write_text("clean drive", encoding="utf-8")
    (usb_mount / "eicar.com").write_bytes(EICAR_STRING)

    allow_mount = tmp_path / "trusted_usb"
    allow_mount.mkdir()
    (allow_mount / "eicar.com").write_bytes(EICAR_STRING)

    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")
    try:
        current_devices: list[USBDeviceInfo] = []
        observed: list[USBScanEvent] = []

        badusb_dev = USBDeviceInfo(
            device_id="usb-1",
            mount_path=usb_mount,
            label="UNTRUSTED_KEY",
            serial_number="DEAD1234",
            vendor_id="1234",
            product_id="abcd",
            is_hid_composite=True,
        )
        trusted_dev = USBDeviceInfo(
            device_id="usb-2",
            mount_path=allow_mount,
            label="CORP_KEY",
            serial_number="CORP-0001",
            vendor_id="cafe",
            product_id="0001",
            is_hid_composite=True,
        )

        daemon = USBMassStorageDaemon(
            engine,
            policy=USBScanPolicy(
                auto_scan_on_connect=True,
                scan_profile=ScanProfile.QUICK,
                poll_interval_seconds=0.1,
                block_badusb_hid=True,
                allowlisted_serials=("CORP-0001",),
            ),
            probe_fn=lambda: list(current_devices),
            on_event=observed.append,
            seed_existing_on_start=False,
        )

        # Connect untrusted composite HID + USB storage -> BadUSB alert + auto-scan detection
        current_devices = [badusb_dev, trusted_dev]
        events = daemon.poll_once()
        event_types = [e.event_type for e in events]
        assert "connected" in event_types
        assert "badusb_alert" in event_types
        assert "scan_completed" in event_types

        completed = [e for e in events if e.event_type == "scan_completed"]
        assert len(completed) == 1  # trusted_dev skipped by allowlist
        assert completed[0].device.device_id == "usb-1"
        assert completed[0].threats_found >= 1

        # Background start/stop lifecycle + disconnect event
        daemon.start()
        assert daemon.is_running is True
        current_devices = []
        time.sleep(0.25)
        daemon.stop()
        assert daemon.is_running is False
        assert any(e.event_type == "disconnected" for e in observed)
        assert daemon.status()["badusb_alerts"] == 1
    finally:
        engine.shutdown()


def test_usb_and_buffer_endpoints_in_cli_and_service(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "defs.db"
    usb_dir = tmp_path / "mock_usb"
    usb_dir.mkdir()
    (usb_dir / "payload.com").write_bytes(EICAR_STRING)

    # CLI usb status / scan / watch
    code_status = cli_main(["--definitions-db", str(db_path), "--json", "usb", "status"])
    assert code_status == EXIT_CLEAN
    out_status = json.loads(capsys.readouterr().out)
    assert "connected_count" in out_status

    code_scan = cli_main(
        ["--definitions-db", str(db_path), "--json", "usb", "scan", "--target", str(usb_dir)]
    )
    assert code_scan == EXIT_THREAT
    out_scan = json.loads(capsys.readouterr().out)
    assert out_scan["threats_found"] >= 1

    code_watch = cli_main(
        [
            "--definitions-db",
            str(db_path),
            "--json",
            "usb",
            "watch",
            "--cycles",
            "1",
            "--interval",
            "0.05",
            "--no-auto-scan",
        ]
    )
    assert code_watch == EXIT_CLEAN
    _ = json.loads(capsys.readouterr().out)

    # REST /api/v1/usb/* & /api/v1/scan/buffer
    engine = SentinelEngine.default(definitions_db_path=db_path)
    with SentinelLocalService(engine=engine, vault_dir=tmp_path / "vault", port=0) as svc:
        headers = {
            "Authorization": f"Bearer {svc.auth_token}",
            "Content-Type": "application/json",
        }
        conn = http.client.HTTPConnection("127.0.0.1", svc.port, timeout=5)
        try:
            conn.request("GET", "/api/v1/usb/status", headers=headers)
            resp = conn.getresponse()
            assert resp.status == 200
            usb_stat = json.loads(resp.read().decode("utf-8"))
            assert "connected_count" in usb_stat

            conn.request(
                "POST",
                "/api/v1/usb/scan",
                body=json.dumps({"mount_path": str(usb_dir)}),
                headers=headers,
            )
            resp = conn.getresponse()
            assert resp.status == 200
            usb_scan_res = json.loads(resp.read().decode("utf-8"))
            assert usb_scan_res["threats_found"] >= 1

            conn.request(
                "POST",
                "/api/v1/scan/buffer",
                body=json.dumps(
                    {
                        "content_base64": base64.b64encode(EICAR_STRING).decode("ascii"),
                        "filename": "amsi_eicar.com",
                        "source": "amsi_test",
                    }
                ),
                headers=headers,
            )
            resp = conn.getresponse()
            assert resp.status == 200
            buf_res = json.loads(resp.read().decode("utf-8"))
            assert buf_res["status"] == "test_artifact"
        finally:
            conn.close()
    engine.shutdown()
