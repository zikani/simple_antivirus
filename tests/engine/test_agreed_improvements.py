"""Tests covering all 5 agreed improvement deliverables.

Covers:
1. Independent kernel surface policy & offline kill-switch binary codec, IPC, and CLI controls.
2. Redacted support diagnostics bundle & definition source freshness report in CLI and UI.
3. Read-only kernel surface status exposure in UI (no surface toggles).
4. Warn-and-report YARA structural lint & license metadata in scripts/validate_definitions.py
   with optional --strict-lint enforcement.
5. Headless PyQt6-free sentinel.engine.monitoring decoupling & recovery lifecycle.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import socket
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel.cli.main import main as cli_main
from sentinel.engine.api import SentinelEngine
from sentinel.engine.diagnostics import (
    DIAGNOSTICS_SCHEMA_VERSION,
    collect_support_diagnostics,
    export_support_diagnostics,
)
from sentinel.engine.integrations.windows_service import (
    BinaryProtocolCodec,
    CBinarySurfacePolicyCommand,
    CBinarySurfaceStatus,
    DriverMessage,
    MessageType,
    NativeComponentError,
    NativeComponentManager,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION,
    StatusCode,
    SurfaceAction,
    SURFACE_CFG_MAGIC,
)
from sentinel.engine.monitoring import (
    PersistentRecoveryStore,
    ProtectionHealth,
    RealTimeMonitorEngine,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class _FakeSurfaceIpcServer:
    """Minimal Unix domain socket server matching SentinelService surface RPC binary ABI."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.enabled_surfaces = 0
        self.kill_switch_active = 0
        self.policy_version = 1
        self.active_mode = 1  # TELEMETRY_ONLY
        self.kill_switch_activations = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf.extend(chunk)
        return bytes(buf)

    def _make_reply(self, req: DriverMessage, status: StatusCode) -> bytes:
        cs = CBinarySurfaceStatus()
        cs.protocol_version = PROTOCOL_VERSION
        cs.enabled_surfaces = self.enabled_surfaces
        cs.kill_switch_active = self.kill_switch_active
        cs.policy_version = self.policy_version
        cs.active_mode = self.active_mode
        cs.decision_deadline_ms = 75
        cs.kill_switch_activations = self.kill_switch_activations
        cs.hard_allowlist_bypasses = 0
        cs.fail_open_fallbacks = 0
        msg = DriverMessage(
            protocol_version=PROTOCOL_VERSION,
            message_type=(
                MessageType.SURFACE_STATUS_REPORT
                if status == StatusCode.OK
                else MessageType.ERROR
            ),
            payload_length=BinaryProtocolCodec.SURFACE_STATUS_SIZE if status == StatusCode.OK else 0,
            request_id=req.request_id,
            correlation_id=req.correlation_id,
            timestamp_utc_ns=req.timestamp_utc_ns,
            status_code=status,
            payload={},
        )
        raw_p = bytes(cs) if status == StatusCode.OK else b""
        return BinaryProtocolCodec.encode_ipc_message(msg, raw_payload=raw_p)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                raw = self._recv_exact(conn, BinaryProtocolCodec.IPC_MESSAGE_SIZE)
                if len(raw) != BinaryProtocolCodec.IPC_MESSAGE_SIZE:
                    continue
                # Extract raw header & payload directly to inspect CBinarySurfacePolicyCommand
                header_magic, proto_ver, msg_type, plen = struct.unpack_from("<IIII", raw, 0)
                if header_magic != PROTOCOL_MAGIC or proto_ver != PROTOCOL_VERSION:
                    continue
                req = BinaryProtocolCodec.decode_ipc_message(raw)
                if msg_type == 15:  # SURFACE_STATUS_QUERY
                    conn.sendall(self._make_reply(req, StatusCode.OK))
                elif msg_type == 14 and plen == BinaryProtocolCodec.SURFACE_CMD_SIZE:
                    payload_off = BinaryProtocolCodec.IPC_MESSAGE_SIZE - 4096
                    cmd = CBinarySurfacePolicyCommand.from_buffer_copy(
                        raw[payload_off : payload_off + plen]
                    )
                    if cmd.magic != SURFACE_CFG_MAGIC or cmd.flags != 0 or cmd.reserved != 0:
                        conn.sendall(self._make_reply(req, StatusCode.MALFORMED_PAYLOAD))
                    elif cmd.action == int(SurfaceAction.KILL_SWITCH):
                        self.kill_switch_active = 1
                        self.enabled_surfaces = 0
                        self.active_mode = 1
                        self.policy_version += 1
                        self.kill_switch_activations += 1
                        conn.sendall(self._make_reply(req, StatusCode.OK))
                    elif cmd.action == int(SurfaceAction.ROLLBACK):
                        self.enabled_surfaces &= ~cmd.surface_mask
                        self.policy_version += 1
                        conn.sendall(self._make_reply(req, StatusCode.OK))
                    elif cmd.action == int(SurfaceAction.ENABLE):
                        if self.kill_switch_active or cmd.policy_version < self.policy_version:
                            conn.sendall(self._make_reply(req, StatusCode.POLICY_REJECTED))
                        else:
                            self.enabled_surfaces |= cmd.surface_mask
                            self.policy_version = cmd.policy_version
                            conn.sendall(self._make_reply(req, StatusCode.OK))
                    elif cmd.action == int(SurfaceAction.DISABLE):
                        if cmd.policy_version < self.policy_version:
                            conn.sendall(self._make_reply(req, StatusCode.POLICY_REJECTED))
                        else:
                            self.enabled_surfaces &= ~cmd.surface_mask
                            self.policy_version = cmd.policy_version
                            conn.sendall(self._make_reply(req, StatusCode.OK))
                    else:
                        conn.sendall(self._make_reply(req, StatusCode.INVALID_TYPE))

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


@pytest.mark.skipif(sys.platform == "win32", reason="This fixture exercises Unix-domain IPC; Windows uses the named-pipe transport tested separately.")
def test_surface_policy_binary_sizes_and_cli_ipc_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert BinaryProtocolCodec.SURFACE_CMD_SIZE == 28
    assert BinaryProtocolCodec.SURFACE_STATUS_SIZE == 48

    sock_path = tmp_path / "surface_svc.sock"
    srv = _FakeSurfaceIpcServer(sock_path)
    try:
        # 1. Read default status via CLI
        rc = cli_main(["kernel", "surface", "--socket-path", str(sock_path), "--json"])
        assert rc == 0
        st = json.loads(capsys.readouterr().out)
        assert st["active_mode"] == "telemetry_only"
        assert st["active_surfaces"] == []
        assert st["kill_switch_active"] is False

        # 2. Enable REGISTRY and FILEOPEN independently
        assert (
            cli_main(
                [
                    "kernel",
                    "surface",
                    "--enable",
                    "registry",
                    "--policy-version",
                    "2",
                    "--socket-path",
                    str(sock_path),
                    "--json",
                ]
            )
            == 0
        )
        st = json.loads(capsys.readouterr().out)
        assert st["active_surfaces"] == ["registry"]

        assert (
            cli_main(
                [
                    "kernel",
                    "surface",
                    "--enable",
                    "fileopen",
                    "--policy-version",
                    "3",
                    "--socket-path",
                    str(sock_path),
                    "--json",
                ]
            )
            == 0
        )
        st = json.loads(capsys.readouterr().out)
        assert set(st["active_surfaces"]) == {"registry", "fileopen"}

        # 3. Roll back FILEOPEN leaves REGISTRY enabled
        assert (
            cli_main(
                [
                    "kernel",
                    "surface",
                    "--rollback",
                    "fileopen",
                    "--socket-path",
                    str(sock_path),
                    "--json",
                ]
            )
            == 0
        )
        st = json.loads(capsys.readouterr().out)
        assert st["active_surfaces"] == ["registry"]

        # 4. Engage offline kill-switch clears all surfaces and rejects re-enable
        assert cli_main(["kernel", "kill-switch", "--socket-path", str(sock_path), "--json"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["kill_switch_active"] is True
        assert st["active_surfaces"] == []
        assert st["active_mode"] == "telemetry_only"
        assert st["kill_switch_activations"] == 1

        rc_rejected = cli_main(
            [
                "kernel",
                "surface",
                "--enable",
                "registry",
                "--policy-version",
                "99",
                "--socket-path",
                str(sock_path),
                "--json",
            ]
        )
        assert rc_rejected != 0
    finally:
        srv.close()


def test_surface_controls_require_windows_elevation_without_socket() -> None:
    mgr = NativeComponentManager()
    if sys.platform != "win32":
        with pytest.raises(NativeComponentError):
            mgr.engage_kill_switch()


def test_redacted_support_bundle_and_definitions_freshness_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sig_fixture = tmp_path / "signatures.json"
    sig_fixture.write_text(
        json.dumps(
            {
                "version": "1.3.4",
                "schema_version": "2.0",
                "verified_definitions": [
                    {
                        "sha256": "a" * 64,
                        "name": "Test.A",
                        "source": "feed-alpha",
                        "added_at": "2026-12-20T00:00:00Z",
                        "license": "CC0-1.0",
                    },
                    {
                        "sha256": "a" * 64,
                        "name": "Test.A.Dup",
                        "source": "feed-beta",
                        "added_at": "2026-12-21T00:00:00Z",
                    },
                ],
                "yara_rules": [
                    (
                        "rule SampleRule {\n"
                        "  meta:\n"
                        '    family = "t"\n'
                        '    source = "s"\n'
                        '    rationale = "r"\n'
                        '    license = "MIT"\n'
                        "  strings:\n"
                        '    $a = "abcdef12"\n'
                        "  condition:\n"
                        "    $a\n"
                        "}\n"
                    )
                ],
            }
        ),
        encoding="utf-8",
    )

    rc = cli_main(["definitions", "freshness", "--signatures", str(sig_fixture), "--json"])
    assert rc == 0
    fresh = json.loads(capsys.readouterr().out)
    assert fresh["total_entries"] == 2
    assert fresh["unique_entries"] == 1
    assert fresh["duplicate_entries"] == 1
    assert fresh["license_present_entries"] == 1
    assert fresh["license_missing_entries"] == 1
    assert fresh["yara_license_present"] == 1

    from sentinel.engine.scanning.cache import ScanCache

    engine = SentinelEngine.default(
        definitions_db_path=tmp_path / "defs.db",
        cache=ScanCache(tmp_path / "cache.db"),
    )
    try:
        bundle = collect_support_diagnostics(
            engine,
            settings_snapshot={
                "api_token": "super-secret-value-1234",
                "note": "Bearer abcdefghijklmnop at /home/alice/secrets.txt",
                "pem": "-----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----",
            },
            signatures_path=sig_fixture,
            redact=True,
        )
        assert bundle["schema_version"] == DIAGNOSTICS_SCHEMA_VERSION
        assert bundle["settings"]["api_token"] == "<REDACTED_SECRET>"
        assert "super-secret-value-1234" not in json.dumps(bundle)
        assert "<REDACTED_TOKEN>" in bundle["settings"]["note"]
        assert "/home/<REDACTED>/" in bundle["settings"]["note"]
        assert bundle["settings"]["pem"] == "<REDACTED_PEM_BLOCK>"
        assert "definition_sources" in bundle
        assert bundle["definition_sources"]["duplicate_entries"] == 1
        assert "kernel_surface_policy" in bundle
        assert bundle["kernel_surface_policy"]["active_mode"] == "telemetry_only"
        assert "pipeline_backpressure" in bundle
        assert "journal_mode" in bundle["engine"]["scan_cache"]

        out_path = tmp_path / "bundle.json"
        meta = export_support_diagnostics(out_path, engine, signatures_path=sig_fixture)
        assert out_path.is_file()
        assert meta["bytes_written"] > 100
    finally:
        engine.shutdown()


def test_validate_definitions_warn_only_and_strict_lint_flag(tmp_path: Path) -> None:
    bad_sig = tmp_path / "warn_sigs.json"
    bad_sig.write_text(
        json.dumps(
            {
                "version": "1.3.4",
                "schema_version": "2.0",
                "verified_definitions": [
                    {
                        "sha256": "b" * 64,
                        "name": "Test.Warn",
                        "family": "test",
                        "source": "internal",
                        "review_status": "verified",
                        "rationale": "Synthetic unit test entry.",
                        "added_at": "2026-12-20T00:00:00Z",
                    }
                ],
                "blacklist": {"b" * 64: "Test.Warn"},
                "suspicious_extensions": [".exe"],
                "double_extension_patterns": [".pdf.exe"],
                "heuristic_folders": ["temp"],
                "heuristic_extensions": [".scr"],
                "file_type_priorities": {
                    "high": [".exe"],
                    "medium": [".zip"],
                    "low": [".txt"],
                },
                "behavioral_signatures": {
                    "suspicious_process_names": ["powershell.exe"],
                    "suspicious_registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
                    "suspicious_network_ports": [4444],
                },
                "yara_rules": [
                    (
                        "rule BroadShortLiteral {\n"
                        "  meta:\n"
                        '    family = "test"\n'
                        '    source = "internal"\n'
                        '    rationale = "test lint warning"\n'
                        "  strings:\n"
                        '    $s = "abcde"\n'
                        "  condition:\n"
                        "    $s\n"
                        "}\n"
                    )
                ],
            }
        ),
        encoding="utf-8",
    )

    script = str(PROJECT_ROOT / "scripts" / "validate_definitions.py")
    common = [
        sys.executable,
        script,
        "--signatures",
        str(bad_sig),
        "--min-hashes",
        "1",
        "--min-yara",
        "1",
        "--min-contextual",
        "0",
        "--json",
    ]
    warn_proc = subprocess.run(common, capture_output=True, text=True, check=False)
    assert warn_proc.returncode == 0, warn_proc.stderr
    report = json.loads(warn_proc.stdout)
    assert report["yara_lint_findings"]
    assert report["license_coverage"]["missing_hash_licenses"] == 1
    assert report["license_coverage"]["missing_yara_licenses"] == 1

    strict_proc = subprocess.run([*common, "--strict-lint"], capture_output=True, text=True, check=False)
    assert strict_proc.returncode == 1


def test_headless_monitoring_engine_has_no_pyqt6_dependency(tmp_path: Path) -> None:
    # Verify in a clean subprocess that importing sentinel.engine.monitoring does not pull in PyQt6
    code = (
        "import sys; "
        "import sentinel.engine.monitoring as m; "
        "assert not any(k.startswith('PyQt6') for k in sys.modules), "
        "[k for k in sys.modules if k.startswith('PyQt6')]"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"PyQt6 leaked into engine.monitoring: {proc.stderr}"

    # Verify RealTimeMonitorEngine overflow recovery works cleanly without Qt
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    target = watch_dir / "sample.bin"
    target.write_bytes(b"hello")
    seen: list[Path] = []
    mon = RealTimeMonitorEngine(
        recovery_db_path=tmp_path / "rec.db",
        queue_maxsize=8,
        debounce_seconds=0.0,
        startup_reconcile=False,
        behavioral_monitoring=False,
        scan_file=lambda p: seen.append(p),
        should_scan_file=lambda p: True,
    )
    assert isinstance(mon._recovery_store, PersistentRecoveryStore)
    assert mon._compute_health()[0] == ProtectionHealth.STOPPED
    mon._recovery_store.enqueue_directory(watch_dir, reason="unit_test")
    recovered = mon.reconcile_dirty_directories(max_files_per_dir=10)
    assert recovered == 1
    assert seen == [target]
    assert mon._recovery_store.counts()["pending"] == 0


def test_settings_page_shows_read_only_surface_status_without_toggles(qapp, tmp_path: Path) -> None:
    from sentinel.core.settings import SettingsStore
    from sentinel.ui.pages.settings_page import SettingsPage
    from PyQt6.QtWidgets import QLabel

    fake_settings = SettingsStore()
    fake_win = SimpleNamespace(
        settings=fake_settings,
        quarantine=SimpleNamespace(get_count=lambda: 0),
        logger=SimpleNamespace(log=lambda *a, **kw: None),
        realtime=None,
    )
    page = SettingsPage(fake_win)
    try:
        fresh_lbl = page.findChild(QLabel, "definitionFreshnessSummary")
        surf_lbl = page.findChild(QLabel, "kernelSurfaceReadOnlyStatus")
        assert fresh_lbl is not None
        assert "read-only" in fresh_lbl.text().lower()
        assert surf_lbl is not None
        assert "read-only" in surf_lbl.text().lower()
        assert "cli" in surf_lbl.text().lower()
    finally:
        page.close()
        page.deleteLater()
