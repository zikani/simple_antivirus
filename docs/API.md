# API Documentation

This document describes the public API for Sentinel Antivirus, useful for integration and extension.

## Core Services API

### ScanEngine

The scanning engine that runs in a separate thread to avoid blocking the UI.

#### Constructor

```python
ScanEngine(
    scan_type: ScanType,
    custom_path: Optional[str] = None,
    settings: Optional[SettingsStore] = None,
    logger: Optional[ActivityLogger] = None,
    quarantine: Optional[QuarantineManager] = None
)
```

**Parameters:**
- `scan_type`: Type of scan (QUICK, FULL, or CUSTOM)
- `custom_path`: For CUSTOM scans, the folder path to scan
- `settings`: Settings store instance (creates default if None)
- `logger`: Activity logger instance (creates default if None)
- `quarantine`: Quarantine manager instance (creates default if None)

#### Signals

```python
progress = pyqtSignal(int, str)  # (percentage, current_file)
threat_found = pyqtSignal(ThreatItem)
finished = pyqtSignal(ScanReport)
```

#### Methods

```python
def start(self) -> None:
    """Start the scan in a background thread."""

def stop(self) -> None:
    """Stop the currently running scan."""
```

#### Example Usage

```python
from sentinel.core import ScanEngine, ScanType

scan_engine = ScanEngine(ScanType.QUICK)
scan_engine.progress.connect(lambda pct, file: print(f"{pct}% - {file}"))
scan_engine.threat_found.connect(lambda threat: print(f"Found: {threat.path}"))
scan_engine.finished.connect(lambda report: print(f"Done: {report.threats_found} threats"))
scan_engine.start()
```

### QuarantineManager

Manages quarantined files with restore and delete operations.

#### Constructor

```python
QuarantineManager(db: Database)
```

#### Methods

```python
def quarantine(
    self, 
    file_path: str | Path, 
    threat_type: str, 
    reason: str
) -> Optional[QuarantineRecord]:
    """
    Move a file to quarantine.
    
    Returns: QuarantineRecord if successful, None otherwise
    """

def restore(self, record_id: int) -> bool:
    """
    Restore a quarantined file to its original location.
    
    Returns: True if successful
    """

def delete_permanently(self, record_id: int) -> bool:
    """
    Permanently delete a quarantined file.
    
    Returns: True if successful
    """

def get_all_records(self) -> list[QuarantineRecord]:
    """Get all quarantine records."""

def get_count(self) -> int:
    """Get the number of quarantined files."""

def get_record(self, record_id: int) -> Optional[QuarantineRecord]:
    """Get a specific quarantine record by ID."""
```

#### Example Usage

```python
from sentinel.core import QuarantineManager, Database

db = Database()
quarantine = QuarantineManager(db)

# Quarantine a file
record = quarantine.quarantine(
    "C:\\Users\\test\\malware.exe",
    "KnownThreat",
    "Hash match in blacklist"
)

# Restore a file
if quarantine.restore(record.id):
    print("File restored successfully")

# Get all quarantined files
for record in quarantine.get_all_records():
    print(f"{record.filename} - {record.threat_type}")
```

### ActivityLogger

Centralized logging service with callback support for real-time updates.

#### Constructor

```python
ActivityLogger(db: Database)
```

#### Methods

```python
def add_callback(self, callback: Callable[[LogEntry], None]) -> None:
    """Add a callback to be called on each new log entry."""

def remove_callback(self, callback: Callable[[LogEntry], None]) -> None:
    """Remove a previously added callback."""

def log(self, tag: str, message: str, time_str: Optional[str] = None) -> LogEntry:
    """
    Add a log entry.
    
    Tags: "OK", "WARN", "INFO", "DANGER"
    """

def get_recent_logs(self, limit: int = 50) -> list[LogEntry]:
    """Get recent log entries."""

# Convenience methods
def log_scan_started(self, scan_type: str) -> LogEntry
def log_scan_completed(self, scan_type: str, files_checked: int, threats_found: int) -> LogEntry
def log_threat_found(self, threat_path: str, threat_type: str) -> LogEntry
def log_threat_quarantined(self, filename: str) -> LogEntry
def log_threat_restored(self, filename: str) -> LogEntry
def log_definitions_updated(self, version: str) -> LogEntry
def log_module_toggled(self, module_name: str, enabled: bool) -> LogEntry
```

#### Example Usage

```python
from sentinel.core import ActivityLogger, Database

db = Database()
logger = ActivityLogger(db)

# Add callback for real-time updates
def on_log(entry):
    print(f"[{entry.tag}] {entry.message}")

logger.add_callback(on_log)

# Log events
logger.log("INFO", "Application started")
logger.log_threat_found("C:\\malware.exe", "KnownThreat")
```

### ModuleManager

Manages protection module states and persistence.

#### Constructor

```python
ModuleManager(settings: SettingsStore)
```

#### Methods

```python
def add_callback(self, callback: Callable[[str, bool], None]) -> None:
    """Add callback for module state changes."""

def remove_callback(self, callback: Callable[[str, bool], None]) -> None:
    """Remove module state change callback."""

def get_module_state(self, key: str) -> bool:
    """Get the enabled state of a module."""

def set_module_state(self, key: str, enabled: bool) -> None:
    """Set the enabled state of a module."""

def get_all_modules(self) -> dict[str, bool]:
    """Get all module states."""

def get_module_definitions(self) -> list[tuple]:
    """Get module definitions (key, icon, name, description, default, premium)."""

def is_module_premium(self, key: str) -> bool:
    """Check if a module is premium-only."""

def get_module_display_name(self, key: str) -> str:
    """Get the display name for a module."""

def get_module_icon(self, key: str) -> str:
    """Get the icon emoji for a module."""

def get_module_description(self, key: str) -> str:
    """Get the description for a module."""

def get_active_count(self) -> int:
    """Get the number of active modules."""

def get_total_count(self) -> int:
    """Get the total number of modules."""
```

#### Example Usage

```python
from sentinel.core import ModuleManager, SettingsStore

settings = SettingsStore()
modules = ModuleManager(settings)

# Toggle a module
modules.set_module_state("file_shield", True)

# Check module state
if modules.get_module_state("web_shield"):
    print("Web shield is active")

# Get all module info
for key, state in modules.get_all_modules().items():
    print(f"{modules.get_module_display_name(key)}: {state}")
```

### SignatureChecker

Performs threat detection using various methods.

#### Constructor

```python
SignatureChecker(db: SignatureDB)
```

#### Methods

```python
def check_eicar(self, file_path: Path) -> tuple[bool, str]:
    """Check for EICAR test string."""

def check_hash(self, file_path: Path) -> tuple[bool, str]:
    """Check against hash blacklist."""

def check_suspicious_extension(self, file_path: Path) -> tuple[bool, str]:
    """Check for suspicious file extensions."""

def check_double_extension(self, file_path: Path) -> tuple[bool, str]:
    """Check for double extension patterns."""

def check_heuristic(self, file_path: Path, max_size_mb: int = 10) -> tuple[bool, str]:
    """Heuristic analysis for suspicious files."""

def classify_threat(self, file_path: Path, max_size_mb: int = 10) -> tuple[ThreatType | None, str]:
    """
    Classify a file using all detection methods.
    
    Returns: (ThreatType or None, reason)
    """
```

#### Example Usage

```python
from sentinel.core import SignatureChecker, SignatureDB
from pathlib import Path

db = SignatureDB()
checker = SignatureChecker(db)

# Check a single file
threat_type, reason = checker.classify_threat(Path("C:\\test.exe"))
if threat_type:
    print(f"Threat detected: {threat_type.value} - {reason}")
```

### SettingsStore

Manages application configuration persistence.

#### Constructor

```python
SettingsStore()
```

#### Properties

```python
auto_quarantine: bool  # Auto-quarantine detected threats
scan_large_files: bool  # Include files >100MB in scans
notifications: bool  # Show desktop notifications
max_file_size_mb: int  # Maximum file size to scan (MB)
excluded_folders: list[str]  # Folders to exclude from scans
last_definition_update: str | None  # Timestamp of last definition update
```

#### Methods

```python
def add_excluded_folder(self, folder: str) -> None:
    """Add a folder to the exclusion list."""

def remove_excluded_folder(self, folder: str) -> None:
    """Remove a folder from the exclusion list."""

def mark_definitions_updated(self) -> None:
    """Mark virus definitions as updated."""

def get_module(self, key: str) -> bool:
    """Get the enabled state of a module."""

def set_module(self, key: str, enabled: bool) -> None:
    """Set the enabled state of a module."""

def all_modules(self) -> dict[str, bool]:
    """Get all module states."""
```

#### Example Usage

```python
from sentinel.core import SettingsStore

settings = SettingsStore()

# Modify settings
settings.auto_quarantine = True
settings.add_excluded_folder("C:\\Games")

# Access settings
if settings.notifications:
    print("Notifications enabled")
```

### Database

SQLite database operations for persistence.

#### Constructor

```python
Database()
```

#### Methods

```python
def add_log(self, time_str: str, tag: str, message: str) -> LogEntry:
    """Add an activity log entry."""

def get_logs(self, limit: int = 50) -> list[LogEntry]:
    """Get recent activity log entries."""

def add_scan_history(
    self,
    scan_type: str,
    files_checked: int,
    threats_found: int,
    duration_seconds: float,
    started_at: datetime,
    finished_at: datetime
) -> int:
    """Add a scan history record. Returns record ID."""

def get_scan_history(self, limit: int = 20) -> list[ScanHistoryRecord]:
    """Get recent scan history."""

def get_last_scan_display(self) -> str:
    """Get formatted last scan time for display."""

def add_quarantine_record(
    self,
    original_path: str,
    quarantine_path: str,
    filename: str,
    threat_type: str,
    reason: str
) -> int:
    """Add a quarantine record. Returns record ID."""

def get_quarantine_records(self) -> list[QuarantineRecord]:
    """Get all quarantine records."""

def get_quarantine_count(self) -> int:
    """Get the number of quarantined files."""

def get_quarantine_by_id(self, record_id: int) -> Optional[QuarantineRecord]:
    """Get a quarantine record by ID."""

def delete_quarantine_record(self, record_id: int) -> None:
    """Delete a quarantine record."""

def increment_stat(self, key: str, amount: int = 1) -> None:
    """Increment a statistic value."""

def get_stat(self, key: str) -> int:
    """Get a statistic value."""

def get_monthly_stats(self) -> dict[str, int | str]:
    """Get aggregated monthly statistics."""
```

#### Example Usage

```python
from sentinel.core import Database
from datetime import datetime

db = Database()

# Add log entry
log = db.add_log("12:00", "INFO", "Test message")

# Get scan history
for scan in db.get_scan_history():
    print(f"{scan.scan_type}: {scan.threats_found} threats")

# Get statistics
stats = db.get_monthly_stats()
print(f"Threats blocked: {stats['threats_blocked']}")
```

## Data Models

### ThreatItem

```python
@dataclass
class ThreatItem:
    path: str
    threat_type: ThreatType
    reason: str
    severity: str = "medium"
    action: str = "detected"
```

### ScanReport

```python
@dataclass
class ScanReport:
    scan_type: ScanType
    files_checked: int
    threats_found: int
    duration_seconds: float
    started_at: datetime
    finished_at: datetime
    threats: list[ThreatItem] = field(default_factory=list)
```

### LogEntry

```python
@dataclass
class LogEntry:
    id: Optional[int]
    time_str: str
    tag: str
    message: str
    created_at: datetime
```

### QuarantineRecord

```python
@dataclass
class QuarantineRecord:
    id: int
    original_path: str
    quarantine_path: str
    filename: str
    threat_type: str
    reason: str
    quarantined_at: datetime
```

### ScanHistoryRecord

```python
@dataclass
class ScanHistoryRecord:
    id: int
    scan_type: str
    files_checked: int
    threats_found: int
    duration_seconds: float
    started_at: datetime
    finished_at: datetime
```

## Enums

### ScanType

```python
class ScanType(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"
```

### ThreatType

```python
class ThreatType(str, Enum):
    TEST = "TestThreat"
    KNOWN = "KnownThreat"
    SUSPICIOUS = "Suspicious"
    HEURISTIC = "Heuristic"
```

## Extension Points

### Custom Detection Rules

To add custom detection rules:

1. Extend `SignatureChecker` with new detection methods
2. Call them from `classify_threat()`
3. Add corresponding `ThreatType` enum value

Example:

```python
class CustomSignatureChecker(SignatureChecker):
    def check_custom_pattern(self, file_path: Path) -> tuple[bool, str]:
        # Your custom detection logic
        return False, ""
    
    def classify_threat(self, file_path: Path, max_size_mb: int = 10):
        # Call parent checks first
        threat_type, reason = super().classify_threat(file_path, max_size_mb)
        if threat_type:
            return threat_type, reason
        
        # Add custom check
        is_custom, custom_reason = self.check_custom_pattern(file_path)
        if is_custom:
            return ThreatType.SUSPICIOUS, custom_reason
        
        return None, ""
```

### Custom Scan Types

To add custom scan types:

1. Add new value to `ScanType` enum
2. Implement logic in `ScanEngine._get_scan_roots()`
3. Add UI button in `ScansPage`

### Custom Modules

To add custom protection modules:

1. Add module definition to `MODULE_DEFINITIONS` in `sentinel/core/constants.py`
2. Module will automatically appear in UI
3. Implement module logic in your custom service

## Integration Example

```python
from sentinel.core import (
    ScanEngine, ScanType, Database, SettingsStore,
    ActivityLogger, QuarantineManager, ModuleManager
)

# Initialize services
db = Database()
settings = SettingsStore()
logger = ActivityLogger(db)
quarantine = QuarantineManager(db)
modules = ModuleManager(settings)

# Run a custom scan
scan_engine = ScanEngine(
    ScanType.CUSTOM,
    custom_path="C:\\Users\\test\\Documents",
    settings=settings,
    logger=logger,
    quarantine=quarantine
)

# Connect signals
def on_progress(pct, file):
    print(f"Scanning: {pct}% - {file}")

def on	threat(threat):
    print(f"Threat detected: {threat.path}")
    # Auto-quarantine if enabled
    if settings.auto_quarantine:
        quarantine.quarantine(threat.path, threat.threat_type.value, threat.reason)

def on_finished(report):
    print(f"Scan complete: {report.threats_found} threats found")

scan_engine.progress.connect(on_progress)
scan_engine.threat_found.connect(on_threat)
scan_engine.finished.connect(on_finished)

# Start scan
scan_engine.start()
```

## Error Handling

All service methods handle common exceptions:

- **File Access Errors**: Caught and logged, operation skipped
- **Database Errors**: Logged, operation fails gracefully
- **Permission Errors**: Caught and logged, file skipped

Services return `None` or `False` on failure rather than raising exceptions.
