# Changelog

All notable changes to the Simple Antivirus project will be documented in this file.

## [1.1.0] - 2025-05-15

### Added
- **Quarantine System**
  - Implemented a robust quarantine management system
  - Added auto-quarantine functionality for detected threats
  - Added quarantine restoration and deletion features
  - Implemented quarantine metadata storage

- **Scanning Improvements**
  - Enhanced threat detection with better heuristics
  - Added support for scanning archives (ZIP, RAR, etc.)
  - Improved scan performance with multi-threading
  - Added detailed scan reports with threat categorization

- **User Interface**
  - Redesigned the scan tab with better progress tracking
  - Added real-time threat notifications
  - Improved log viewer with filtering and search
  - Added system tray integration

- **Security**
  - Added file integrity verification
  - Improved signature validation
  - Added secure deletion of quarantine items
  - Enhanced error handling and logging

### Changed
- Refactored core scanning engine for better performance
- Updated virus database format for better extensibility
- Improved error messages and user feedback
- Optimized resource usage during scans

### Fixed
- Fixed issue with false positives in heuristic analysis
- Resolved memory leaks in the GUI
- Fixed issues with file locking during scans
- Addressed various UI/UX issues

## [1.0.0] - 2024-01-01

### Added
- Initial release of Simple Antivirus
- Basic file scanning functionality
- Signature-based detection
- Simple GUI interface

---

*Note: This project follows [Semantic Versioning](https://semver.org/).*
