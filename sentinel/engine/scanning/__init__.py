"""Scanning pipeline modules for Sentinel Core."""

from sentinel.engine.scanning.archive_scanner import ArchiveScanner, ArchiveScanOutcome
from sentinel.engine.scanning.cache import (
    ScanCache,
    get_shared_scan_cache,
    reset_shared_scan_cache,
)
from sentinel.engine.scanning.file_identity import identify_file_type
from sentinel.engine.scanning.file_reader import compute_sha256_streaming, read_header_bytes
from sentinel.engine.scanning.traversal import DiscoveredItem, iter_scan_targets

__all__ = [
    "ArchiveScanOutcome",
    "ArchiveScanner",
    "DiscoveredItem",
    "ScanCache",
    "compute_sha256_streaming",
    "get_shared_scan_cache",
    "identify_file_type",
    "iter_scan_targets",
    "read_header_bytes",
    "reset_shared_scan_cache",
]
