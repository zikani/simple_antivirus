"""Background USB mass-storage monitoring daemon with BadUSB HID anomaly checks and auto-scan."""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional

from sentinel.engine.models import ScanProfile, ScanRequest, ScanResult

if TYPE_CHECKING:
    from sentinel.engine.api import SentinelEngine

logger = logging.getLogger("sentinel.engine.usb")

_DRIVE_REMOVABLE = 2


@dataclass(frozen=True)
class USBDeviceInfo:
    """Normalized metadata describing a connected removable/USB storage volume."""

    device_id: str
    mount_path: Path
    label: str = ""
    filesystem: str = ""
    serial_number: str = ""
    vendor_id: str = ""
    product_id: str = ""
    bus_type: str = "USB"
    total_bytes: int = 0
    is_hid_composite: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "mount_path": str(self.mount_path),
            "label": self.label,
            "filesystem": self.filesystem,
            "serial_number": self.serial_number,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "bus_type": self.bus_type,
            "total_bytes": self.total_bytes,
            "is_hid_composite": self.is_hid_composite,
        }


@dataclass(frozen=True)
class USBScanPolicy:
    """Configuration policy controlling automatic scanning and BadUSB guardrails."""

    auto_scan_on_connect: bool = True
    scan_profile: ScanProfile = ScanProfile.STANDARD
    max_workers: int = 2
    io_workers: int = 2
    batch_size: int = 16
    low_priority: bool = True
    poll_interval_seconds: float = 2.0
    block_badusb_hid: bool = True
    allowlisted_serials: tuple[str, ...] = ()
    allowlisted_vid_pid: tuple[str, ...] = ()


@dataclass(frozen=True)
class USBScanEvent:
    """Audit event emitted on USB arrival, removal, BadUSB anomaly, or scan completion."""

    event_type: str  # "connected", "disconnected", "badusb_alert", "scan_completed", "scan_error"
    device: USBDeviceInfo
    scan_result: Optional[ScanResult] = None
    threats_found: int = 0
    error: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "event_type": self.event_type,
            "device": self.device.to_dict(),
            "threats_found": self.threats_found,
            "error": self.error,
            "timestamp": self.timestamp,
        }
        if self.scan_result is not None:
            payload["summary"] = self.scan_result.summary.to_dict()
        return payload


def _discover_windows_removable() -> list[USBDeviceInfo]:  # pragma: no cover - Windows API
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    mask = int(kernel32.GetLogicalDrives())
    devices: list[USBDeviceInfo] = []
    for idx in range(26):
        if not (mask & (1 << idx)):
            continue
        letter = chr(ord("A") + idx)
        root = f"{letter}:\\"
        if int(kernel32.GetDriveTypeW(root)) != _DRIVE_REMOVABLE:
            continue
        vol_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(261)
        serial_val = ctypes.c_uint32(0)
        ok = kernel32.GetVolumeInformationW(
            root, vol_buf, 260, ctypes.byref(serial_val), None, None, fs_buf, 260
        )
        mount = Path(root)
        if not mount.exists():
            continue
        total_bytes = 0
        try:
            st_vfs = os.statvfs(root) if hasattr(os, "statvfs") else None
            if st_vfs is not None:
                total_bytes = int(st_vfs.f_frsize * st_vfs.f_blocks)
        except OSError:
            pass
        serial_hex = f"{serial_val.value:08x}" if ok else ""
        devices.append(
            USBDeviceInfo(
                device_id=f"win:{letter}:{serial_hex or 'noserial'}",
                mount_path=mount,
                label=vol_buf.value if ok else "",
                filesystem=fs_buf.value if ok else "",
                serial_number=serial_hex,
                bus_type="USB",
                total_bytes=total_bytes,
            )
        )
    return devices


def _discover_linux_removable() -> list[USBDeviceInfo]:
    devices: list[USBDeviceInfo] = []
    sys_block = Path("/sys/block")
    if not sys_block.exists():
        return devices

    removable_devs: dict[str, dict[str, str]] = {}
    for blk_dir in sys_block.iterdir():
        rem_file = blk_dir / "removable"
        try:
            if rem_file.exists() and rem_file.read_text(encoding="utf-8", errors="ignore").strip() == "1":
                dev_name = blk_dir.name
                vendor = ""
                model = ""
                vendor_f = blk_dir / "device" / "vendor"
                model_f = blk_dir / "device" / "model"
                if vendor_f.exists():
                    vendor = vendor_f.read_text(encoding="utf-8", errors="ignore").strip()
                if model_f.exists():
                    model = model_f.read_text(encoding="utf-8", errors="ignore").strip()
                removable_devs[dev_name] = {"vendor": vendor, "model": model}
        except OSError:
            continue

    if not removable_devs:
        return devices

    mounts_file = Path("/proc/mounts")
    if not mounts_file.exists():
        return devices

    try:
        mount_lines = mounts_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return devices

    seen_mounts: set[str] = set()
    for line in mount_lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        dev_node, mount_raw, fs_type = parts[0], parts[1], parts[2]
        if not dev_node.startswith("/dev/"):
            continue
        base_node = dev_node.rsplit("/", 1)[-1]
        matched_parent = next((k for k in removable_devs if base_node.startswith(k)), None)
        if matched_parent is None:
            continue
        mount_str = mount_raw.replace("\\040", " ")
        if mount_str in seen_mounts:
            continue
        seen_mounts.add(mount_str)
        mount_path = Path(mount_str)
        if not mount_path.exists():
            continue
        meta = removable_devs[matched_parent]
        total_bytes = 0
        try:
            if hasattr(os, "statvfs"):
                vfs = os.statvfs(mount_path)
                total_bytes = int(vfs.f_frsize * vfs.f_blocks)
        except OSError:
            pass
        label = " ".join(x for x in (meta["vendor"], meta["model"]) if x).strip()
        devices.append(
            USBDeviceInfo(
                device_id=f"linux:{dev_node}:{mount_str}",
                mount_path=mount_path,
                label=label or base_node,
                filesystem=fs_type,
                bus_type="USB",
                total_bytes=total_bytes,
            )
        )
    return devices


def _discover_macos_removable() -> list[USBDeviceInfo]:  # pragma: no cover - macOS
    volumes = Path("/Volumes")
    if not volumes.exists():
        return []
    devices: list[USBDeviceInfo] = []
    try:
        root_dev = os.stat("/").st_dev
    except OSError:
        root_dev = -1
    for entry in volumes.iterdir():
        try:
            if not entry.is_dir() or entry.is_symlink():
                continue
            st = entry.stat()
            if st.st_dev == root_dev:
                continue
            devices.append(
                USBDeviceInfo(
                    device_id=f"macos:{st.st_dev}:{entry.name}",
                    mount_path=entry,
                    label=entry.name,
                    bus_type="USB",
                )
            )
        except OSError:
            continue
    return devices


def discover_removable_volumes() -> list[USBDeviceInfo]:
    """Enumerate mounted removable/USB mass-storage volumes on the current OS."""
    if sys.platform.startswith("win"):
        return _discover_windows_removable()
    if sys.platform.startswith("linux"):
        return _discover_linux_removable()
    if sys.platform == "darwin":
        return _discover_macos_removable()
    return []


class USBMassStorageDaemon:
    """
    Background monitor watching USB mass-storage device arrivals and removals.
    Automatically launches non-blocking SentinelEngine scans on newly connected volumes
    and raises BadUSB alerts when composite mass-storage + HID spoofing is observed.
    """

    def __init__(
        self,
        engine: "SentinelEngine",
        *,
        policy: Optional[USBScanPolicy] = None,
        probe_fn: Optional[Callable[[], list[USBDeviceInfo]]] = None,
        hid_probe_fn: Optional[Callable[[], list[dict[str, str]]]] = None,
        on_event: Optional[Callable[[USBScanEvent], None]] = None,
        seed_existing_on_start: bool = True,
        max_events: int = 200,
    ) -> None:
        self.engine = engine
        self.policy = policy or USBScanPolicy()
        self._probe_fn = probe_fn or discover_removable_volumes
        self._hid_probe_fn = hid_probe_fn
        self._on_event = on_event
        self._seed_existing_on_start = bool(seed_existing_on_start)

        self._lock = threading.RLock()
        self._known_devices: dict[str, USBDeviceInfo] = {}
        self._scan_history: dict[str, dict[str, Any]] = {}
        self._events: deque[USBScanEvent] = deque(maxlen=max(20, int(max_events)))
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._total_scans_completed = 0
        self._total_threats_found = 0
        self._badusb_alerts = 0
        self._last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running and self._thread is not None and self._thread.is_alive()

    def _emit(self, event: USBScanEvent) -> None:
        with self._lock:
            self._events.append(event)
            if event.event_type == "badusb_alert":
                self._badusb_alerts += 1
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception as exc:  # pragma: no cover
                logger.debug("USB event callback failed: %s", exc)

    def _is_allowlisted(self, device: USBDeviceInfo) -> bool:
        if device.serial_number and device.serial_number in self.policy.allowlisted_serials:
            return True
        if device.vendor_id and device.product_id:
            vp = f"{device.vendor_id.lower()}:{device.product_id.lower()}"
            if vp in {x.lower() for x in self.policy.allowlisted_vid_pid}:
                return True
        return False

    def _check_badusb(self, device: USBDeviceInfo) -> bool:
        if not self.policy.block_badusb_hid or self._is_allowlisted(device):
            return False
        if device.is_hid_composite:
            return True
        if self._hid_probe_fn is not None and device.vendor_id and device.product_id:
            try:
                hid_devs = self._hid_probe_fn() or []
            except Exception:
                hid_devs = []
            for item in hid_devs:
                if (
                    str(item.get("vendor_id", "")).lower() == device.vendor_id.lower()
                    and str(item.get("product_id", "")).lower() == device.product_id.lower()
                ):
                    return True
        return False

    def scan_device(self, device: USBDeviceInfo) -> USBScanEvent:
        """Execute an explicit bounded SentinelEngine scan on a USB mount point."""
        if not device.mount_path.exists():
            err = f"USB mount path does not exist: {device.mount_path}"
            ev = USBScanEvent(event_type="scan_error", device=device, error=err)
            with self._lock:
                self._last_error = err
            self._emit(ev)
            return ev

        req = ScanRequest(
            target=device.mount_path,
            profile=self.policy.scan_profile,
            max_workers=self.policy.max_workers,
            io_workers=self.policy.io_workers,
            batch_size=self.policy.batch_size,
            low_priority=self.policy.low_priority,
            use_cache=True,
        )
        try:
            res = self.engine.scan(req)
            threats = int(res.summary.threats_found)
            with self._lock:
                self._total_scans_completed += 1
                self._total_threats_found += threats
                self._scan_history[device.device_id] = {
                    "mount_path": str(device.mount_path),
                    "threats_found": threats,
                    "scanned": res.summary.scanned,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
            ev = USBScanEvent(
                event_type="scan_completed",
                device=device,
                scan_result=res,
                threats_found=threats,
            )
            self._emit(ev)
            return ev
        except Exception as exc:
            err = f"USB scan failure on {device.mount_path}: {exc}"
            ev = USBScanEvent(event_type="scan_error", device=device, error=err)
            with self._lock:
                self._last_error = err
            self._emit(ev)
            return ev

    def poll_once(self) -> list[USBScanEvent]:
        """Probe current USB devices, detect arrivals/removals, and auto-scan new drives."""
        emitted: list[USBScanEvent] = []
        try:
            current_list = list(self._probe_fn() or [])
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            logger.debug("USB probe failed: %s", exc)
            return emitted

        current_map = {dev.device_id: dev for dev in current_list}
        with self._lock:
            prev_ids = set(self._known_devices.keys())
            new_ids = [did for did in current_map if did not in prev_ids]
            removed = [self._known_devices[did] for did in prev_ids if did not in current_map]
            self._known_devices = dict(current_map)

        for rem in removed:
            ev = USBScanEvent(event_type="disconnected", device=rem)
            self._emit(ev)
            emitted.append(ev)

        for did in new_ids:
            dev = current_map[did]
            conn_ev = USBScanEvent(event_type="connected", device=dev)
            self._emit(conn_ev)
            emitted.append(conn_ev)

            if self._check_badusb(dev):
                alert_ev = USBScanEvent(
                    event_type="badusb_alert",
                    device=dev,
                    error=(
                        f"Composite USB storage + HID keyboard spoofing interface detected on "
                        f"{dev.mount_path} (VID={dev.vendor_id or 'unknown'} PID={dev.product_id or 'unknown'})"
                    ),
                )
                self._emit(alert_ev)
                emitted.append(alert_ev)

            if self.policy.auto_scan_on_connect and not self._is_allowlisted(dev):
                scan_ev = self.scan_device(dev)
                emitted.append(scan_ev)

        return emitted

    def _run_loop(self) -> None:
        interval = max(0.1, float(self.policy.poll_interval_seconds))
        while not self._stop_event.is_set():
            self.poll_once()
            if self._stop_event.wait(interval):
                break

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._stop_event.clear()
            if self._seed_existing_on_start:
                try:
                    existing = {d.device_id: d for d in (self._probe_fn() or [])}
                    self._known_devices = existing
                except Exception as exc:
                    self._last_error = str(exc)
            self._running = True
            self._thread = threading.Thread(
                target=self._run_loop, name="sentinel-usb-daemon", daemon=True
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        with self._lock:
            self._running = False
            self._stop_event.set()
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def list_devices(self) -> list[USBDeviceInfo]:
        with self._lock:
            if self._running and self._known_devices:
                return list(self._known_devices.values())
        return list(self._probe_fn() or [])

    def recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._events)[-max(1, int(limit)) :]
        return [e.to_dict() for e in items]

    def status(self) -> dict[str, Any]:
        with self._lock:
            devices = list(self._known_devices.values())
            return {
                "running": self.is_running,
                "auto_scan_on_connect": self.policy.auto_scan_on_connect,
                "connected_count": len(devices),
                "connected_devices": [d.to_dict() for d in devices],
                "total_scans_completed": self._total_scans_completed,
                "total_threats_found": self._total_threats_found,
                "badusb_alerts": self._badusb_alerts,
                "last_error": self._last_error,
                "recent_events": [e.to_dict() for e in list(self._events)[-10:]],
            }
