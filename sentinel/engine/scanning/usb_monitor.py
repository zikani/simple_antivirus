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
_DRIVE_FIXED = 3

# Win32 storage IOCTLs used to detect USB-bus volumes that report DRIVE_FIXED.
_IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x2D1080
_IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400
_STORAGE_DEVICE_DESCRIPTOR_BUS_TYPE_OFFSET = 28
_BUS_TYPE_USB = 7
_STOR_PROP_QUERY_SIZE = 12


def _drive_is_usb_bus(root: str) -> bool:
    """Return True when the volume's backing disk reports BusTypeUsb.

    USB hard-drive enclosures and some flash devices enumerate as DRIVE_FIXED,
    so GetDriveTypeW alone misses them; the storage stack still exposes the
    real bus type via IOCTL_STORAGE_QUERY_PROPERTY.
    """
    if not sys.platform.startswith("win"):
        return False
    import ctypes
    import struct
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    handle = kernel32.CreateFileW(root, 0, 0x3, None, 3, 0, None)
    if not handle or handle == wintypes.HANDLE(-1).value:
        return False
    try:
        dev_num = ctypes.create_string_buffer(12)
        returned = wintypes.DWORD(0)
        if not kernel32.DeviceIoControl(
            handle,
            _IOCTL_STORAGE_GET_DEVICE_NUMBER,
            None,
            0,
            dev_num,
            12,
            ctypes.byref(returned),
            None,
        ):
            return False
        query = ctypes.create_string_buffer(_STOR_PROP_QUERY_SIZE)
        struct.pack_into("<II", query, 0, 0, 0)  # StorageDeviceProperty / PropertyStandardQuery
        out = ctypes.create_string_buffer(1024)
        if not kernel32.DeviceIoControl(
            handle,
            _IOCTL_STORAGE_QUERY_PROPERTY,
            query,
            _STOR_PROP_QUERY_SIZE,
            out,
            len(out),
            ctypes.byref(returned),
            None,
        ):
            return False
        if int(returned.value) < _STORAGE_DEVICE_DESCRIPTOR_BUS_TYPE_OFFSET + 4:
            return False
        return (
            struct.unpack_from("<I", out, _STORAGE_DEVICE_DESCRIPTOR_BUS_TYPE_OFFSET)[0]
            == _BUS_TYPE_USB
        )
    finally:
        kernel32.CloseHandle(handle)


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
        drive_type = int(kernel32.GetDriveTypeW(root))
        if drive_type == _DRIVE_REMOVABLE:
            pass
        elif drive_type == _DRIVE_FIXED and _drive_is_usb_bus(root):
            pass
        else:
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


if sys.platform.startswith("win"):

    class _WindowsDeviceChangeListener:
        """Hidden top-level window receiving WM_DEVICECHANGE broadcasts.

        A message-only (HWND_MESSAGE) window does not receive broadcasts, so this
        creates a real but never-shown top-level window on a dedicated thread with
        its own message pump, plus a DBT_DEVTYP_VOLUME device notification. Each
        arrival/removal/node-change sets the supplied wake callback so the daemon
        can re-probe immediately instead of waiting for the next poll tick.
        """

        _WM_DEVICECHANGE = 0x0219
        _WM_CLOSE = 0x0010
        _DBT_DEVICEARRIVAL = 0x8000
        _DBT_DEVICEREMOVECOMPLETE = 0x8004
        _DBT_DEVNODES_CHANGED = 0x0007
        _DBT_DEVTYP_VOLUME = 0x00000002
        _DEVICE_NOTIFY_WINDOW_HANDLE = 0x00000000
        _WS_EX_TOOLWINDOW = 0x00000080
        _WS_EX_NOACTIVATE = 0x08000000
        _WS_POPUP = 0x80000000

        def __init__(self, on_device_event: Callable[[], None]) -> None:
            import ctypes
            from ctypes import wintypes

            self._ctypes = ctypes
            self._wintypes = wintypes
            # ctypes.wintypes has no LRESULT alias; it is a signed pointer-sized int.
            self._lresult_t = ctypes.c_ssize_t
            self._user32 = ctypes.WinDLL("user32", use_last_error=True)
            self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            self._on_device_event = on_device_event
            self._thread: Optional[threading.Thread] = None
            self._hwnd: Optional[int] = None
            self._notify_handle: Optional[int] = None
            self._ready = threading.Event()
            self._start_error: Optional[str] = None

            lresult_t = self._lresult_t
            wndproc_type = ctypes.WINFUNCTYPE(
                lresult_t,
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            )
            self._wndproc = wndproc_type(self._wndproc_impl)

            class _WNDCLASSW(ctypes.Structure):
                _fields_ = [
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", wndproc_type),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HANDLE),
                    ("hCursor", wintypes.HANDLE),
                    ("hbrBackground", wintypes.HANDLE),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                ]

            self._wndclass_t = _WNDCLASSW

            u32 = self._user32
            u32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
            u32.RegisterClassW.restype = wintypes.ATOM
            u32.CreateWindowExW.restype = wintypes.HWND
            u32.CreateWindowExW.argtypes = [
                wintypes.DWORD,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                wintypes.DWORD,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.HWND,
                wintypes.HMENU,
                wintypes.HINSTANCE,
                wintypes.LPVOID,
            ]
            u32.DefWindowProcW.restype = lresult_t
            u32.DefWindowProcW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            u32.DestroyWindow.argtypes = [wintypes.HWND]
            u32.DestroyWindow.restype = wintypes.BOOL
            u32.PostQuitMessage.argtypes = [ctypes.c_int]
            u32.GetMessageW.restype = wintypes.BOOL
            u32.GetMessageW.argtypes = [
                ctypes.POINTER(wintypes.MSG),
                wintypes.HWND,
                wintypes.UINT,
                wintypes.UINT,
            ]
            u32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
            u32.TranslateMessage.restype = wintypes.BOOL
            u32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
            u32.DispatchMessageW.restype = lresult_t
            u32.RegisterDeviceNotificationW.restype = wintypes.HANDLE
            u32.RegisterDeviceNotificationW.argtypes = [
                wintypes.HANDLE,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            u32.UnregisterDeviceNotification.argtypes = [wintypes.HANDLE]
            u32.PostMessageW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            self._kernel32.GetModuleHandleW.restype = wintypes.HMODULE
            self._kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]

        def _wndproc_impl(self, hwnd, msg, wparam, lparam):
            if msg == self._WM_DEVICECHANGE and wparam in (
                self._DBT_DEVICEARRIVAL,
                self._DBT_DEVICEREMOVECOMPLETE,
                self._DBT_DEVNODES_CHANGED,
            ):
                try:
                    self._on_device_event()
                except Exception:  # pragma: no cover - callback must never break wndproc
                    pass
            if msg == self._WM_CLOSE:
                self._user32.DestroyWindow(hwnd)
                self._user32.PostQuitMessage(0)
                return 0
            return self._user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        def _run(self) -> None:
            ctypes = self._ctypes
            wintypes = self._wintypes
            user32 = self._user32
            class_name = f"SentinelUSBDevMon_{os.getpid()}_{id(self):x}"
            try:
                wndclass = self._wndclass_t()
                wndclass.lpfnWndProc = self._wndproc
                wndclass.hInstance = self._kernel32.GetModuleHandleW(None)
                wndclass.lpszClassName = class_name
                if not user32.RegisterClassW(ctypes.byref(wndclass)):
                    raise OSError(
                        f"RegisterClassW failed (err={ctypes.get_last_error()})"
                    )
                hwnd = user32.CreateWindowExW(
                    self._WS_EX_TOOLWINDOW | self._WS_EX_NOACTIVATE,
                    class_name,
                    class_name,
                    self._WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    wndclass.hInstance,
                    None,
                )
                if not hwnd:
                    raise OSError(
                        f"CreateWindowExW failed (err={ctypes.get_last_error()})"
                    )
                self._hwnd = int(hwnd)
                import struct

                filter_buf = ctypes.create_string_buffer(
                    struct.pack(
                        "<III",
                        12,  # sizeof(DEV_BROADCAST_HDR)
                        self._DBT_DEVTYP_VOLUME,
                        0,
                    )
                )
                self._notify_handle = user32.RegisterDeviceNotificationW(
                    wintypes.HANDLE(self._hwnd),
                    filter_buf,
                    self._DEVICE_NOTIFY_WINDOW_HANDLE,
                )
            except Exception as exc:  # pragma: no cover - platform-specific
                self._start_error = str(exc)
                self._ready.set()
                return

            self._ready.set()
            msg = wintypes.MSG()
            try:
                while True:
                    res = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                    if res <= 0:
                        break
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
            finally:
                if self._notify_handle:
                    user32.UnregisterDeviceNotification(self._notify_handle)
                    self._notify_handle = None
                if self._hwnd:
                    user32.DestroyWindow(wintypes.HANDLE(self._hwnd))
                    self._hwnd = None

        @property
        def is_running(self) -> bool:
            return self._thread is not None and self._thread.is_alive()

        def start(self, timeout: float = 5.0) -> None:
            if self._thread is not None and self._thread.is_alive():
                return
            self._ready.clear()
            self._start_error = None
            self._thread = threading.Thread(
                target=self._run, name="sentinel-usb-devchange", daemon=True
            )
            self._thread.start()
            if not self._ready.wait(timeout=timeout):
                raise RuntimeError("USB device-change listener timed out")
            if self._start_error is not None:
                raise RuntimeError(self._start_error)

        def stop(self, timeout: float = 3.0) -> None:
            thread = self._thread
            hwnd = self._hwnd
            if hwnd:
                try:
                    self._user32.PostMessageW(hwnd, self._WM_CLOSE, 0, 0)
                except Exception:  # pragma: no cover
                    pass
            if thread is not None and thread.is_alive():
                thread.join(timeout=timeout)
            self._thread = None
            self._hwnd = None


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
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._device_listener: Optional[Any] = None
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
            # Sleep until the next scheduled poll or until a WM_DEVICECHANGE
            # broadcast (volume arrival/removal/node change) wakes us early.
            self._wake_event.wait(interval)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._wake_event.clear()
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
            if sys.platform.startswith("win") and self._device_listener is None:
                listener = _WindowsDeviceChangeListener(self._wake_event.set)
                try:
                    listener.start()
                    self._device_listener = listener
                except Exception as exc:  # pragma: no cover - listener is best-effort
                    logger.debug("USB device-change listener unavailable: %s", exc)

    def stop(self, timeout: float = 2.0) -> None:
        listener = self._device_listener
        self._device_listener = None
        if listener is not None:
            try:
                listener.stop()
            except Exception:  # pragma: no cover
                pass
        with self._lock:
            self._running = False
            self._stop_event.set()
            self._wake_event.set()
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
                "device_change_listener_active": bool(
                    self._device_listener is not None
                    and getattr(self._device_listener, "is_running", False)
                ),
                "auto_scan_on_connect": self.policy.auto_scan_on_connect,
                "connected_count": len(devices),
                "connected_devices": [d.to_dict() for d in devices],
                "total_scans_completed": self._total_scans_completed,
                "total_threats_found": self._total_threats_found,
                "badusb_alerts": self._badusb_alerts,
                "last_error": self._last_error,
                "recent_events": [e.to_dict() for e in list(self._events)[-10:]],
            }
