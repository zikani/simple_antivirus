"""Performance monitoring module for system health and optimization."""

from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

import psutil

from sentinel.utils.paths import quarantine_dir, quick_scan_roots


@dataclass
class SystemHealth:
    """System health metrics."""
    cpu_percent: float
    memory_used_gb: float
    memory_total_gb: float
    memory_percent: float
    disk_used_gb: float
    disk_total_gb: float
    disk_percent: float
    health_status: str  # "Good", "Fair", "Poor"
    timestamp: datetime


@dataclass
class JunkFileCategory:
    """Junk file category information."""
    name: str
    size_bytes: int
    file_count: int
    paths: list[Path]


@dataclass
class StartupProgram:
    """Startup program information."""
    name: str
    path: str
    enabled: bool
    impact: str  # "low", "medium", "high"


class PerformanceMonitor:
    """Monitor system performance and provide optimization tools."""
    
    def __init__(self):
        self._junk_categories = None
        self._startup_programs = None
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            pass
    
    def get_system_health(self, cpu_sample_interval: float | None = None) -> SystemHealth:
        """Get current system health metrics without blocking the caller by default."""
        cpu_percent = psutil.cpu_percent(interval=cpu_sample_interval)
        
        memory = psutil.virtual_memory()
        memory_used_gb = memory.used / (1024**3)
        memory_total_gb = memory.total / (1024**3)
        memory_percent = memory.percent
        
        disk = psutil.disk_usage('/')
        disk_used_gb = disk.used / (1024**3)
        disk_total_gb = disk.total / (1024**3)
        disk_percent = disk.percent
        
        # Determine overall health status
        health_status = self._calculate_health_status(
            cpu_percent, memory_percent, disk_percent
        )
        
        return SystemHealth(
            cpu_percent=cpu_percent,
            memory_used_gb=memory_used_gb,
            memory_total_gb=memory_total_gb,
            memory_percent=memory_percent,
            disk_used_gb=disk_used_gb,
            disk_total_gb=disk_total_gb,
            disk_percent=disk_percent,
            health_status=health_status,
            timestamp=datetime.now()
        )
    
    def _calculate_health_status(self, cpu: float, memory: float, disk: float) -> str:
        """Calculate overall health status from individual metrics."""
        issues = 0
        if cpu > 80:
            issues += 1
        if memory > 85:
            issues += 1
        if disk > 90:
            issues += 1
        
        if issues == 0:
            return "Good"
        elif issues == 1:
            return "Fair"
        else:
            return "Poor"
    
    def scan_junk_files(self) -> list[JunkFileCategory]:
        """Scan for junk files on the system."""
        categories = []
        
        # Temporary files
        temp_files = self._scan_temp_files()
        if temp_files:
            categories.append(temp_files)
        
        # Browser cache (Chrome, Firefox, Edge)
        browser_cache = self._scan_browser_cache()
        if browser_cache:
            categories.append(browser_cache)
        
        # Application cache
        app_cache = self._scan_application_cache()
        if app_cache:
            categories.append(app_cache)
        
        # System logs
        system_logs = self._scan_system_logs()
        if system_logs:
            categories.append(system_logs)
        
        # Recycle bin
        recycle_bin = self._scan_recycle_bin()
        if recycle_bin:
            categories.append(recycle_bin)
        
        self._junk_categories = categories
        return categories
    
    def _scan_temp_files(self) -> Optional[JunkFileCategory]:
        """Scan temporary files."""
        import tempfile
        temp_dirs = []
        for env_key in ("TEMP", "TMP", "TMPDIR"):
            val = os.environ.get(env_key)
            if val:
                temp_dirs.append(Path(val))
        sys_tmp = Path(tempfile.gettempdir())
        if sys_tmp not in temp_dirs:
            temp_dirs.append(sys_tmp)

        paths = []
        total_size = 0
        seen = set()

        for temp_dir in temp_dirs:
            if temp_dir.exists():
                try:
                    for item in temp_dir.iterdir():
                        if item in seen:
                            continue
                        seen.add(item)
                        if item.is_file() and not item.name.startswith(".X"):
                            try:
                                size = item.stat().st_size
                                total_size += size
                                paths.append(item)
                            except (OSError, PermissionError):
                                pass
                except (OSError, PermissionError):
                    pass

        if total_size > 0:
            return JunkFileCategory(
                name="Temporary files",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths,
            )
        return None

    def _scandir_stats(self, root_dir: Path, suffix: str | None = None, max_files: int = 10000) -> tuple[list[Path], int]:
        """Fast iterative directory traversal using os.scandir without following symlinks."""
        paths: list[Path] = []
        total_size = 0
        stack = [str(root_dir)]
        suffix_lower = suffix.lower() if suffix else None

        while stack and len(paths) < max_files:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                if suffix_lower and not entry.name.lower().endswith(suffix_lower):
                                    continue
                                total_size += entry.stat(follow_symlinks=False).st_size
                                paths.append(Path(entry.path))
                                if len(paths) >= max_files:
                                    break
                        except (OSError, PermissionError):
                            continue
            except (OSError, PermissionError):
                continue

        return paths, total_size

    def _scan_browser_cache(self) -> Optional[JunkFileCategory]:
        """Scan browser cache directories."""
        cache_dirs = []
        home = Path.home()

        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            up = Path(user_profile)
            cache_dirs.extend([
                up / "AppData/Local/Google/Chrome/User Data/Default/Cache",
                up / "AppData/Local/Microsoft/Edge/User Data/Default/Cache",
            ])
            ff = up / "AppData/Local/Mozilla/Firefox/Profiles"
            if ff.exists():
                cache_dirs.extend(ff.glob("*/cache2"))

        # Linux / macOS browser caches
        cache_dirs.extend([
            home / ".cache/google-chrome/Default/Cache",
            home / ".cache/chromium/Default/Cache",
            home / ".cache/microsoft-edge/Default/Cache",
            home / "Library/Caches/Google/Chrome/Default/Cache",
        ])
        linux_ff = home / ".cache/mozilla/firefox"
        if linux_ff.exists():
            cache_dirs.extend(linux_ff.glob("*/cache2"))

        paths = []
        total_size = 0

        for cache_dir in cache_dirs:
            if not cache_dir.exists():
                continue
            found_paths, found_size = self._scandir_stats(cache_dir)
            paths.extend(found_paths)
            total_size += found_size

        if total_size > 0:
            return JunkFileCategory(
                name="Browser cache",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths,
            )
        return None

    def _scan_application_cache(self) -> Optional[JunkFileCategory]:
        """Scan application cache directories."""
        cache_dirs = []
        home = Path.home()

        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            cache_dirs.append(Path(user_profile) / "AppData/Local/Temp")
        win_prefetch = Path("C:/Windows/Prefetch")
        if win_prefetch.exists():
            cache_dirs.append(win_prefetch)

        # User pip/thumbnails/fontconfig/app caches (safe user-owned cache subdirs)
        for sub in (".cache/thumbnails", ".cache/pip", ".pytest_cache"):
            p = home / sub if sub.startswith(".") else Path(sub)
            if p.exists():
                cache_dirs.append(p)

        paths = []
        total_size = 0

        for cache_dir in cache_dirs:
            if not cache_dir.exists():
                continue
            found_paths, found_size = self._scandir_stats(cache_dir)
            paths.extend(found_paths)
            total_size += found_size

        if total_size > 0:
            return JunkFileCategory(
                name="Application cache",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths,
            )
        return None

    def _scan_system_logs(self) -> Optional[JunkFileCategory]:
        """Scan rotated/user log files."""
        log_dirs = [
            Path("C:/Windows/Logs"),
            Path("C:/Windows/Temp"),
            Path.home() / ".local/share/xorg",
        ]

        paths = []
        total_size = 0

        for log_dir in log_dirs:
            if log_dir.exists():
                found_paths, found_size = self._scandir_stats(log_dir, suffix=".log")
                paths.extend(found_paths)
                total_size += found_size

        if total_size > 0:
            return JunkFileCategory(
                name="System logs",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths,
            )
        return None

    def _scan_recycle_bin(self) -> Optional[JunkFileCategory]:
        """Scan recycle bin / user trash."""
        trash_dirs = [
            Path("C:/$Recycle.Bin"),
            Path.home() / ".local/share/Trash/files",
        ]

        paths = []
        total_size = 0

        for trash_dir in trash_dirs:
            if not trash_dir.exists():
                continue
            found_paths, found_size = self._scandir_stats(trash_dir)
            paths.extend(found_paths)
            total_size += found_size

        if total_size > 0:
            return JunkFileCategory(
                name="Trash / Recycle bin",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths,
            )
        return None

    def clean_junk_files(self, categories: list[JunkFileCategory]) -> int:
        """Clean junk files from selected categories."""
        total_cleaned = 0
        
        for category in categories:
            for path in category.paths:
                try:
                    if path.is_file():
                        path.unlink()
                        total_cleaned += 1
                    elif path.is_dir():
                        shutil.rmtree(path, ignore_errors=True)
                        total_cleaned += 1
                except (OSError, PermissionError):
                    pass
        
        self._junk_categories = None
        return total_cleaned
    
    def get_startup_programs(self) -> list[StartupProgram]:
        """Get list of startup programs."""
        if self._startup_programs is None:
            self._startup_programs = self._load_startup_programs()
        return self._startup_programs
    
    def _load_startup_programs(self) -> list[StartupProgram]:
        """Load startup programs from Windows registry or XDG autostart."""
        programs = []

        try:
            import winreg

            for root_key in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    startup_key = winreg.OpenKey(
                        root_key,
                        r"Software\Microsoft\Windows\CurrentVersion\Run",
                    )
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(startup_key, i)
                            impact = self._estimate_startup_impact(value)
                            programs.append(StartupProgram(
                                name=name,
                                path=value,
                                enabled=True,
                                impact=impact,
                            ))
                            i += 1
                        except OSError:
                            break
                    winreg.CloseKey(startup_key)
                except OSError:
                    pass
        except (ImportError, OSError):
            # Cross-platform XDG autostart entries on Linux
            autostart_dirs = [
                Path.home() / ".config/autostart",
                Path("/etc/xdg/autostart"),
            ]
            seen_names = set()
            for adir in autostart_dirs:
                if not adir.exists():
                    continue
                for desktop_file in sorted(adir.glob("*.desktop")):
                    try:
                        text = desktop_file.read_text(encoding="utf-8", errors="ignore")
                        name = desktop_file.stem
                        exec_cmd = str(desktop_file)
                        enabled = True
                        for line in text.splitlines():
                            if line.startswith("Name=") and name == desktop_file.stem:
                                name = line.split("=", 1)[1].strip()
                            elif line.startswith("Exec="):
                                exec_cmd = line.split("=", 1)[1].strip()
                            elif line.startswith("Hidden=true") or line.startswith("X-GNOME-Autostart-enabled=false"):
                                enabled = False
                        if name not in seen_names:
                            seen_names.add(name)
                            programs.append(StartupProgram(
                                name=name,
                                path=exec_cmd,
                                enabled=enabled,
                                impact=self._estimate_startup_impact(exec_cmd),
                            ))
                    except OSError:
                        pass

        return programs
    
    def _estimate_startup_impact(self, path: str) -> str:
        """Estimate startup impact based on program type."""
        path_lower = path.lower()
        
        # High impact programs
        high_impact = ['antivirus', 'vpn', 'backup', 'sync', 'cloud']
        if any(keyword in path_lower for keyword in high_impact):
            return "high"
        
        # Medium impact programs
        medium_impact = ['slack', 'teams', 'discord', 'spotify', 'chrome', 'firefox']
        if any(keyword in path_lower for keyword in medium_impact):
            return "medium"
        
        return "low"
    
    def toggle_startup_program(self, program_name: str, enable: bool) -> bool:
        """Enable or disable a startup program."""
        try:
            import winreg
            
            # Try current user first
            startup_key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0, winreg.KEY_ALL_ACCESS
            )
            
            try:
                if enable:
                    # Need to restore from backup - simplified for now
                    pass
                else:
                    # Disable by removing
                    winreg.DeleteValue(startup_key, program_name)
                winreg.CloseKey(startup_key)
                self._startup_programs = None
                return True
            except OSError:
                winreg.CloseKey(startup_key)
            
            # Try local machine
            startup_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0, winreg.KEY_ALL_ACCESS
            )
            
            try:
                if not enable:
                    winreg.DeleteValue(startup_key, program_name)
                winreg.CloseKey(startup_key)
                self._startup_programs = None
                return True
            except OSError:
                winreg.CloseKey(startup_key)
                
        except (ImportError, OSError):
            # Cross-platform XDG autostart toggle on Linux
            user_autostart = Path.home() / ".config/autostart"
            system_autostart = Path("/etc/xdg/autostart")
            target_file = None
            for directory in (user_autostart, system_autostart):
                if not directory.exists():
                    continue
                for desktop_file in directory.glob("*.desktop"):
                    try:
                        content = desktop_file.read_text(encoding="utf-8", errors="ignore")
                        stem_match = desktop_file.stem == program_name
                        name_match = any(
                            line.strip() == f"Name={program_name}"
                            for line in content.splitlines()
                        )
                        if stem_match or name_match:
                            target_file = desktop_file
                            break
                    except OSError:
                        continue
                if target_file is not None:
                    break

            if target_file is not None:
                try:
                    content = target_file.read_text(encoding="utf-8", errors="ignore")
                    lines = [
                        line for line in content.splitlines()
                        if not line.startswith("Hidden=")
                        and not line.startswith("X-GNOME-Autostart-enabled=")
                    ]
                    lines.append(f"Hidden={'false' if enable else 'true'}")
                    lines.append(f"X-GNOME-Autostart-enabled={'true' if enable else 'false'}")
                    user_autostart.mkdir(parents=True, exist_ok=True)
                    dest = user_autostart / target_file.name
                    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
                    self._startup_programs = None
                    return True
                except OSError:
                    return False

        return False
    
    def format_size(self, size_bytes: int) -> str:
        """Format bytes to human readable string."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
