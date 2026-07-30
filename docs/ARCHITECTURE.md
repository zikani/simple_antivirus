# Architecture Documentation

This document describes the architecture and design decisions behind Sentinel Antivirus.

## Overview

Sentinel is a modular PyQt5 desktop application with a clean separation between UI, business logic, and data persistence layers. The application follows a service-oriented architecture pattern with dependency injection.

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Presentation Layer                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │  MainWindow  │  │   Pages      │  │   Widgets    │      │
│  │  (Navigation)│  │ (Status,     │  │ (Reusable    │      │
│  │              │  │  Scans,      │  │  Components) │      │
│  └──────────────┘  │  Quarantine, │  └──────────────┘      │
│                   │  Settings)    │                         │
│                   └──────────────┘                         │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                         Service Layer                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ ScanEngine   │  │QuarantineMgr │  │ActivityLogger│      │
│  │ (QThread)    │  │              │  │              │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ModuleManager │  │SignatureCheck│  │ SettingsStore│      │
│  │              │  │              │  │              │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                          Data Layer                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Database   │  │ SignatureDB  │  │  Config JSON │      │
│  │  (SQLite)    │  │              │  │              │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│  ┌──────────────┐                                              │
│  │ Quarantine FS│                                              │
│  │ (File System)│                                              │
│  └──────────────┘                                              │
└─────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. Presentation Layer (`sentinel/ui/`)

#### MainWindow
- **Purpose**: Main application window with sidebar navigation
- **Responsibilities**:
  - Manages page navigation via QStackedWidget
  - Coordinates between pages and services
  - Updates quarantine badge count
  - Initializes and holds references to all services

#### Pages
- **StatusPage**: Main dashboard with scan controls, module toggles, activity log
- **ScansPage**: Scan type selection, live progress, results table, scan history
- **QuarantinePage**: Quarantine management with restore/delete actions
- **SettingsPage**: Configuration UI for app settings
- **PlaceholderPage**: Coming soon pages for premium features

#### Widgets
- **StatusRing**: Circular progress indicator with radar sweep animation
- **ToggleSwitch**: Custom pill-shaped on/off switch
- **QuickCard**: Reusable card component for quick actions
- **ModuleCard**: Card with toggle for protection modules
- **LogRow**: Activity log entry widget

### 2. Service Layer (`sentinel/core/`)

#### ScanEngine
- **Purpose**: Thread-based file scanning engine
- **Implementation**: QThread for non-blocking UI
- **Signals**:
  - `progress(int, str)`: Scan percentage and current file
  - `threat_found(ThreatItem)`: Threat detection event
  - `finished(ScanReport)`: Scan completion with results
- **Scan Types**:
  - Quick: Downloads, Desktop, Documents, Temp
  - Full: All accessible drives
  - Custom: User-selected folder

#### QuarantineManager
- **Purpose**: Isolate and manage detected threats
- **Operations**:
  - `quarantine()`: Move file to quarantine with UUID rename
  - `restore()`: Move file back to original location
  - `delete_permanently()`: Remove quarantined file
- **Storage**: `%APPDATA%\Sentinel\quarantine\`

#### ActivityLogger
- **Purpose**: Centralized logging service
- **Features**:
  - Callback system for real-time UI updates
  - Predefined log methods for common events
  - SQLite persistence
- **Log Types**: OK, WARN, INFO, DANGER

#### ModuleManager
- **Purpose**: Protection module state management
- **Features**:
  - Toggle module on/off
  - Persist state to config
  - Callback notifications for UI updates
- **Modules**: File Shield, Web Shield, Email Guard, Firewall, Ransomware Shield, Behavior Shield

#### SignatureChecker
- **Purpose**: Threat detection and classification
- **Detection Methods**:
  - EICAR test string detection
  - Hash blacklist matching
  - Suspicious extension checking
  - Double extension patterns
  - Heuristic analysis (small executables in risky folders)

#### SettingsStore
- **Purpose**: Application configuration persistence
- **Storage**: JSON file at `%APPDATA%\Sentinel\config.json`
- **Settings**: Auto-quarantine, scan large files, notifications, exclusions, module states

### 3. Data Layer (`sentinel/core/`)

#### Database
- **Purpose**: SQLite persistence for application data
- **Tables**:
  - `activity_log`: Timestamped log entries
  - `scan_history`: Scan records with metadata
  - `quarantine`: Quarantined file metadata
  - `stats`: Aggregate statistics
- **Features**: Thread-safe operations, automatic schema initialization

#### SignatureDB
- **Purpose**: Load and manage detection signatures
- **Storage**: JSON file at `data/signatures.json`
- **Contents**: Hash blacklist, suspicious extensions, heuristic rules

## Data Flow

### Scan Operation Flow

```
User clicks "Run Smart Scan"
    ↓
StatusPage.start_scan()
    ↓
ScanEngine (QThread) started
    ↓
Walk directories (respecting exclusions)
    ↓
For each file:
    - Check file size limits
    - Skip quarantine folder
    - SignatureChecker.classify_threat()
    ↓
If threat detected:
    - Emit threat_found signal
    - Auto-quarantine if enabled
    - Log to activity log
    ↓
Emit progress signals
    ↓
On completion:
    - Emit finished signal
    - Save scan history to DB
    - Update statistics
    - Refresh UI
```

### Quarantine Flow

```
Threat detected during scan
    ↓
QuarantineManager.quarantine()
    ↓
Generate UUID filename
    ↓
Move file to quarantine directory
    ↓
Save metadata to database
    ↓
Update quarantine badge
```

### Module Toggle Flow

```
User toggles module switch
    ↓
ModuleCard._on_toggled()
    ↓
ModuleManager.set_module_state()
    ↓
SettingsStore.save()
    ↓
ActivityLogger.log_module_toggled()
    ↓
UI callback updates display
```

## Design Patterns

### Dependency Injection
Services are injected into pages via MainWindow constructor, enabling easy testing and loose coupling.

### Observer Pattern
ActivityLogger uses callbacks to notify UI components of new log entries in real-time.

### Strategy Pattern
Different scan types (Quick, Full, Custom) use the same ScanEngine with different root directories.

### Repository Pattern
Database and SettingsStore abstract data access, providing clean interfaces for persistence.

## Threading Model

- **Main Thread**: UI rendering and event handling
- **Scan Thread**: QThread-based ScanEngine for file scanning
- **Signal/Slot**: Thread-safe communication between scan thread and UI

## Security Considerations

### Quarantine Implementation
- Files are renamed with UUID to prevent name collisions
- Original path preserved for restoration
- Quarantine directory excluded from scans

### File Access
- Permission errors are caught and logged
- System-protected paths are skipped
- File size limits prevent memory issues

### Data Storage
- Database uses SQLite with proper transaction handling
- Config file stored in user AppData (protected)
- No hardcoded credentials or sensitive data

## Performance Optimizations

### Scanning
- File size limits prevent scanning large binaries
- Heuristic checks only on small files in risky folders
- Progress updates throttled (every 50 files)

### UI
- QThread prevents UI blocking during scans
- Lazy loading of page content
- Efficient widget reuse

### Database
- Indexed queries on common fields
- Connection pooling via single Database instance
- Batch operations for statistics

## Extension Points

### Adding New Scan Types
1. Add new `ScanType` enum value
2. Implement root directory logic in `ScanEngine._get_scan_roots()`
3. Add UI button in ScansPage

### Adding New Detection Rules
1. Add rule to `SignatureChecker`
2. Update `data/signatures.json` if needed
3. Add corresponding `ThreatType` enum value

### Adding New Protection Modules
1. Add module definition to `MODULE_DEFINITIONS` in constants
2. Update default config
3. ModuleCard will auto-render from definitions

## Technology Stack

- **GUI Framework**: PyQt5
- **Database**: SQLite (via sqlite3 stdlib)
- **Configuration**: JSON
- **Scanning**: Python stdlib (os, pathlib, hashlib)
- **Testing**: pytest

## Future Enhancements

### Planned Features
- Real-time file system monitoring
- Scheduled scans
- Cloud-based signature updates
- Network traffic analysis
- Behavior-based threat detection

### Scalability Considerations
- Plugin architecture for custom scanners
- REST API for remote management
- Distributed scanning for enterprise deployments
