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
    
    def get_system_health(self) -> SystemHealth:
        """Get current system health metrics."""
        cpu_percent = psutil.cpu_percent(interval=0.5)
        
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
        temp_dirs = [
            Path(os.environ.get('TEMP', '')),
            Path(os.environ.get('TMP', '')),
        ]
        
        paths = []
        total_size = 0
        
        for temp_dir in temp_dirs:
            if temp_dir.exists():
                try:
                    for item in temp_dir.rglob('*'):
                        if item.is_file():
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
                paths=paths
            )
        return None
    
    def _scan_browser_cache(self) -> Optional[JunkFileCategory]:
        """Scan browser cache directories."""
        cache_dirs = []
        
        user_profile = Path(os.environ.get('USERPROFILE', ''))
        if user_profile:
            # Chrome
            chrome_cache = user_profile / 'AppData/Local/Google/Chrome/User Data/Default/Cache'
            if chrome_cache.exists():
                cache_dirs.append(chrome_cache)
            
            # Firefox
            firefox_cache = user_profile / 'AppData/Local/Mozilla/Firefox/Profiles'
            if firefox_cache.exists():
                for profile in firefox_cache.glob('*/cache2'):
                    cache_dirs.append(profile)
            
            # Edge
            edge_cache = user_profile / 'AppData/Local/Microsoft/Edge/User Data/Default/Cache'
            if edge_cache.exists():
                cache_dirs.append(edge_cache)
        
        paths = []
        total_size = 0
        
        for cache_dir in cache_dirs:
            try:
                for item in cache_dir.rglob('*'):
                    if item.is_file():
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
                name="Browser cache",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths
            )
        return None
    
    def _scan_application_cache(self) -> Optional[JunkFileCategory]:
        """Scan application cache directories."""
        cache_dirs = []
        
        user_profile = Path(os.environ.get('USERPROFILE', ''))
        if user_profile:
            # Windows cache
            windows_cache = user_profile / 'AppData/Local/Temp'
            if windows_cache.exists():
                cache_dirs.append(windows_cache)
            
            # Prefetch
            prefetch = Path('C:/Windows/Prefetch')
            if prefetch.exists():
                cache_dirs.append(prefetch)
        
        paths = []
        total_size = 0
        
        for cache_dir in cache_dirs:
            try:
                for item in cache_dir.rglob('*'):
                    if item.is_file():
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
                name="Application cache",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths
            )
        return None
    
    def _scan_system_logs(self) -> Optional[JunkFileCategory]:
        """Scan system log files."""
        log_dirs = [
            Path('C:/Windows/Logs'),
            Path('C:/Windows/Temp'),
        ]
        
        paths = []
        total_size = 0
        
        for log_dir in log_dirs:
            if log_dir.exists():
                try:
                    for item in log_dir.rglob('*.log'):
                        if item.is_file():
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
                name="System logs",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths
            )
        return None
    
    def _scan_recycle_bin(self) -> Optional[JunkFileCategory]:
        """Scan recycle bin."""
        recycle_dir = Path('C:/$Recycle.Bin')
        
        if not recycle_dir.exists():
            return None
        
        paths = []
        total_size = 0
        
        try:
            for item in recycle_dir.rglob('*'):
                if item.is_file():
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
                name="Recycle bin",
                size_bytes=total_size,
                file_count=len(paths),
                paths=paths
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
        """Load startup programs from Windows registry."""
        programs = []
        
        try:
            import winreg
            
            # Current user startup programs
            startup_key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run"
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
                        impact=impact
                    ))
                    i += 1
                except WindowsError:
                    break
            
            winreg.CloseKey(startup_key)
            
            # All users startup programs
            startup_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run"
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
                        impact=impact
                    ))
                    i += 1
                except WindowsError:
                    break
            
            winreg.CloseKey(startup_key)
            
        except (ImportError, WindowsError, OSError):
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
            except WindowsError:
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
            except WindowsError:
                winreg.CloseKey(startup_key)
                
        except (ImportError, WindowsError, OSError):
            pass
        
        return False
    
    def format_size(self, size_bytes: int) -> str:
        """Format bytes to human readable string."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
