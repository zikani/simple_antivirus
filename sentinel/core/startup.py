"""Cross-platform OS login startup registration helper (always launches in tray)."""

from __future__ import annotations

import os
import plistlib
import shlex
import sys
from pathlib import Path
from typing import Any, Optional

from sentinel.utils.paths import is_frozen, project_root

WINDOWS_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
WINDOWS_RUN_VALUE_NAME = "Sentinel"
LINUX_AUTOSTART_FILENAME = "sentinel.desktop"
MACOS_LAUNCHAGENT_LABEL = "org.sentinel.antivirus"


def build_startup_command(
    *,
    platform_name: Optional[str] = None,
    executable: Optional[str] = None,
    frozen: Optional[bool] = None,
    root_dir: Optional[Path] = None,
    tray: bool = True,
) -> list[str]:
    """Build the command arguments used when launching Sentinel at OS login."""
    plat = platform_name or sys.platform
    exe_path = Path(executable or sys.executable).resolve()
    use_frozen = is_frozen() if frozen is None else bool(frozen)

    if use_frozen:
        cmd = [str(exe_path)]
    else:
        if plat == "win32" and exe_path.name.lower() == "python.exe":
            pythonw = exe_path.with_name("pythonw.exe")
            if pythonw.exists():
                exe_path = pythonw
        entry = (root_dir or project_root()) / "main.py"
        cmd = [str(exe_path), str(entry)]

    if tray:
        cmd.append("--tray")
    return cmd


def format_windows_run_command(cmd: list[str]) -> str:
    """Quote executable/script arguments cleanly for Windows HKCU\\...\\Run."""
    parts: list[str] = []
    for arg in cmd:
        if arg.startswith("--"):
            parts.append(arg)
        else:
            parts.append(f'"{arg}"')
    return " ".join(parts)


def _linux_desktop_path(autostart_dir: Optional[Path] = None) -> Path:
    if autostart_dir is not None:
        return Path(autostart_dir) / LINUX_AUTOSTART_FILENAME
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_cfg).expanduser() if xdg_cfg else Path.home() / ".config"
    return base / "autostart" / LINUX_AUTOSTART_FILENAME


def _macos_plist_path(launch_agents_dir: Optional[Path] = None) -> Path:
    if launch_agents_dir is not None:
        return Path(launch_agents_dir) / f"{MACOS_LAUNCHAGENT_LABEL}.plist"
    return Path.home() / "Library" / "LaunchAgents" / f"{MACOS_LAUNCHAGENT_LABEL}.plist"


def is_startup_enabled(
    *,
    platform_name: Optional[str] = None,
    autostart_dir: Optional[Path] = None,
    launch_agents_dir: Optional[Path] = None,
    winreg_module: Optional[Any] = None,
) -> bool:
    """Return True if Sentinel is registered to launch at OS sign-in."""
    plat = platform_name or sys.platform
    if plat == "win32":
        reg = winreg_module
        if reg is None:
            try:
                import winreg as reg  # type: ignore[no-redef]
            except ImportError:
                return False
        try:
            key = reg.OpenKey(reg.HKEY_CURRENT_USER, WINDOWS_RUN_SUBKEY, 0, reg.KEY_READ)
            try:
                val, _ = reg.QueryValueEx(key, WINDOWS_RUN_VALUE_NAME)
                return bool(str(val or "").strip())
            finally:
                reg.CloseKey(key)
        except OSError:
            return False

    if plat == "darwin":
        plist_path = _macos_plist_path(launch_agents_dir)
        return plist_path.is_file()

    desktop_path = _linux_desktop_path(autostart_dir)
    if not desktop_path.is_file():
        return False
    try:
        content = desktop_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in content.splitlines():
        if line.strip().lower() == "x-gnome-autostart-enabled=false":
            return False
    return "Exec=" in content


def set_startup_enabled(
    enabled: bool,
    *,
    platform_name: Optional[str] = None,
    autostart_dir: Optional[Path] = None,
    launch_agents_dir: Optional[Path] = None,
    winreg_module: Optional[Any] = None,
    executable: Optional[str] = None,
    frozen: Optional[bool] = None,
    root_dir: Optional[Path] = None,
) -> tuple[bool, str]:
    """Register or remove Sentinel's OS startup entry, launching silently to system tray."""
    plat = platform_name or sys.platform
    cmd = build_startup_command(
        platform_name=plat,
        executable=executable,
        frozen=frozen,
        root_dir=root_dir,
        tray=True,
    )

    if plat == "win32":
        reg = winreg_module
        if reg is None:
            try:
                import winreg as reg  # type: ignore[no-redef]
            except ImportError as exc:
                return False, f"winreg unavailable: {exc}"
        try:
            key = reg.CreateKeyEx(
                reg.HKEY_CURRENT_USER,
                WINDOWS_RUN_SUBKEY,
                0,
                reg.KEY_SET_VALUE | reg.KEY_READ,
            )
            try:
                if enabled:
                    reg_val = format_windows_run_command(cmd)
                    reg.SetValueEx(key, WINDOWS_RUN_VALUE_NAME, 0, reg.REG_SZ, reg_val)
                    return True, f"Registered Windows startup entry ({reg_val})"
                try:
                    reg.DeleteValue(key, WINDOWS_RUN_VALUE_NAME)
                except FileNotFoundError:
                    pass
                except OSError:
                    # Query whether it already disappeared
                    try:
                        reg.QueryValueEx(key, WINDOWS_RUN_VALUE_NAME)
                        raise
                    except OSError:
                        pass
                return True, "Removed Windows startup entry"
            finally:
                reg.CloseKey(key)
        except OSError as exc:
            return False, f"Could not update Windows startup entry: {exc}"

    if plat == "darwin":
        plist_path = _macos_plist_path(launch_agents_dir)
        try:
            if enabled:
                plist_path.parent.mkdir(parents=True, exist_ok=True)
                payload = {
                    "Label": MACOS_LAUNCHAGENT_LABEL,
                    "ProgramArguments": cmd,
                    "RunAtLoad": True,
                    "KeepAlive": False,
                }
                with open(plist_path, "wb") as f:
                    plistlib.dump(payload, f)
                return True, f"Registered macOS LaunchAgent ({plist_path})"
            if plist_path.exists():
                plist_path.unlink()
            return True, "Removed macOS LaunchAgent"
        except OSError as exc:
            return False, f"Could not update macOS LaunchAgent: {exc}"

    desktop_path = _linux_desktop_path(autostart_dir)
    try:
        if enabled:
            desktop_path.parent.mkdir(parents=True, exist_ok=True)
            exec_line = " ".join(shlex.quote(part) for part in cmd)
            icon_path = (root_dir or project_root()) / "assets" / "icons" / "sentinel_256.png"
            desktop_body = "\n".join(
                [
                    "[Desktop Entry]",
                    "Type=Application",
                    "Version=1.0",
                    "Name=Sentinel Antivirus",
                    "Comment=Sentinel Real-Time Protection (System Tray)",
                    f"Exec={exec_line}",
                    f"Icon={icon_path}",
                    "Terminal=false",
                    "Categories=Utility;Security;",
                    "StartupNotify=false",
                    "X-GNOME-Autostart-enabled=true",
                    "X-KDE-autostart-after=panel",
                    "",
                ]
            )
            desktop_path.write_text(desktop_body, encoding="utf-8")
            return True, f"Registered Linux autostart entry ({desktop_path})"
        if desktop_path.exists():
            desktop_path.unlink()
        return True, "Removed Linux autostart entry"
    except OSError as exc:
        return False, f"Could not update Linux autostart entry: {exc}"


__all__ = [
    "LINUX_AUTOSTART_FILENAME",
    "MACOS_LAUNCHAGENT_LABEL",
    "WINDOWS_RUN_SUBKEY",
    "WINDOWS_RUN_VALUE_NAME",
    "build_startup_command",
    "format_windows_run_command",
    "is_startup_enabled",
    "set_startup_enabled",
]
