"""Modular scan pipeline executor and detector routing helpers.

Strictly independent of PyQt6 and sentinel.ui.
"""

from sentinel.engine.pipeline.executor import (
    DetectorExecutionRejectedError,
    DetectorHungError,
    DetectorQueueFullError,
    _DaemonTimeoutExecutor,
    _DetectorTelemetry,
    _ExecutorTask,
    _GLOBAL_STUCK_LOCK,
    _executor_worker_entry,
    _isolated_detector_worker,
    _prune_global_stuck_threads,
    _wake_workers_for_gc,
    get_global_stuck_worker_count,
)
from sentinel.engine.pipeline.routing import (
    _DOC_EXTENSIONS,
    _PrefetchedItem,
    _SCRIPT_EXTENSIONS,
    _SPECIALIZED_STATIC_CAPS,
    _detector_applies,
    _detector_capabilities_for,
    _detector_id_for,
)

__all__ = [
    "DetectorExecutionRejectedError",
    "DetectorHungError",
    "DetectorQueueFullError",
    "_DOC_EXTENSIONS",
    "_DaemonTimeoutExecutor",
    "_DetectorTelemetry",
    "_ExecutorTask",
    "_GLOBAL_STUCK_LOCK",
    "_PrefetchedItem",
    "_SCRIPT_EXTENSIONS",
    "_SPECIALIZED_STATIC_CAPS",
    "_detector_applies",
    "_detector_capabilities_for",
    "_detector_id_for",
    "_executor_worker_entry",
    "_isolated_detector_worker",
    "_prune_global_stuck_threads",
    "_wake_workers_for_gc",
    "get_global_stuck_worker_count",
]
