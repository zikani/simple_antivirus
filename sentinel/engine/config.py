"""Engine configuration and hard safety ceilings."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.version import __version__

ENGINE_VERSION = __version__

EICAR_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

# Hard safety ceilings (cannot be bypassed by user configuration)
MAX_FILE_SIZE_MB_CEILING = 512
MAX_WORKERS_CEILING = 8
MAX_ARCHIVE_DEPTH_CEILING = 5
MAX_ARCHIVE_EXPANDED_BYTES_CEILING = 256 * 1024 * 1024  # 256 MB
MAX_ARCHIVE_ENTRIES_CEILING = 1000
MAX_COMPRESSION_RATIO_CEILING = 100.0
ARCHIVE_TIMEOUT_SECONDS_CEILING = 30.0
QUEUE_MAXSIZE_CEILING = 2048


def clamp_int(value: int, minimum: int, maximum: int) -> int:
    """Clamp integer value between minimum and maximum inclusive."""
    return max(minimum, min(int(value), maximum))


def clamp_float(value: float, minimum: float, maximum: float) -> float:
    """Clamp float value between minimum and maximum inclusive."""
    return max(minimum, min(float(value), maximum))


@dataclass(frozen=True)
class EngineConfig:
    """Immutable engine configuration enforcing conservative safety bounds."""

    engine_version: str = ENGINE_VERSION
    default_max_file_size_mb: int = 100
    default_max_workers: int = 4
    default_queue_maxsize: int = 256
    default_max_archive_depth: int = 3
    default_max_archive_expanded_bytes: int = 64 * 1024 * 1024  # 64 MB
    default_max_archive_entries: int = 250
    default_max_compression_ratio: float = 50.0
    default_archive_timeout_seconds: float = 10.0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "default_max_file_size_mb",
            clamp_int(self.default_max_file_size_mb, 1, MAX_FILE_SIZE_MB_CEILING),
        )
        object.__setattr__(
            self,
            "default_max_workers",
            clamp_int(self.default_max_workers, 1, MAX_WORKERS_CEILING),
        )
        object.__setattr__(
            self,
            "default_queue_maxsize",
            clamp_int(self.default_queue_maxsize, 8, QUEUE_MAXSIZE_CEILING),
        )
        object.__setattr__(
            self,
            "default_max_archive_depth",
            clamp_int(self.default_max_archive_depth, 1, MAX_ARCHIVE_DEPTH_CEILING),
        )
        object.__setattr__(
            self,
            "default_max_archive_expanded_bytes",
            clamp_int(
                self.default_max_archive_expanded_bytes,
                1024 * 1024,
                MAX_ARCHIVE_EXPANDED_BYTES_CEILING,
            ),
        )
        object.__setattr__(
            self,
            "default_max_archive_entries",
            clamp_int(self.default_max_archive_entries, 1, MAX_ARCHIVE_ENTRIES_CEILING),
        )
        object.__setattr__(
            self,
            "default_max_compression_ratio",
            clamp_float(
                self.default_max_compression_ratio, 2.0, MAX_COMPRESSION_RATIO_CEILING
            ),
        )
        object.__setattr__(
            self,
            "default_archive_timeout_seconds",
            clamp_float(
                self.default_archive_timeout_seconds,
                0.5,
                ARCHIVE_TIMEOUT_SECONDS_CEILING,
            ),
        )
