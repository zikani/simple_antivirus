"""Bounded daemon timeout and process-isolated detector execution helpers.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import logging
import multiprocessing
import queue
import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from sentinel.engine.detection.base import Detector, FileContext
from sentinel.engine.models import DetectionEvidence, DetectorHealthState
from sentinel.engine.pipeline.routing import _detector_id_for

logger = logging.getLogger("sentinel.engine")

class DetectorQueueFullError(RuntimeError):
    """Raised when bounded detector execution queue capacity is exhausted."""


class DetectorExecutionRejectedError(RuntimeError):
    """Raised when detector execution is rejected by admission control or shutdown."""


class DetectorHungError(TimeoutError):
    """Raised immediately when an earlier invocation for a detector is still hung in-flight."""


_GLOBAL_STUCK_LOCK = threading.Lock()
_GLOBAL_STUCK_THREADS: list[threading.Thread] = []


def _prune_global_stuck_threads() -> list[threading.Thread]:
    with _GLOBAL_STUCK_LOCK:
        alive = [t for t in _GLOBAL_STUCK_THREADS if t.is_alive()]
        _GLOBAL_STUCK_THREADS[:] = alive
        return list(alive)


def get_global_stuck_worker_count() -> int:
    """Return current live count of stuck daemon detector worker threads across executors."""
    return len(_prune_global_stuck_threads())


def _isolated_detector_worker(detector: Detector, context: FileContext, result_queue: Any) -> None:
    """Child-process entrypoint for killable untrusted/third-party detector execution."""
    try:
        hits = list(detector.inspect(context) or [])
        result_queue.put(("ok", hits))
    except BaseException as exc:  # pragma: no cover - surfaced across IPC queue
        result_queue.put(("err", f"{type(exc).__name__}: {exc}"))


@dataclass
class _ExecutorTask:
    fn: Callable[[], Any]
    detector_id: Optional[str]
    result_box: list[Any] = field(default_factory=list)
    exc_box: list[Optional[BaseException]] = field(default_factory=lambda: [None])
    done_event: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    started: bool = False
    cancelled: bool = False
    timed_out_while_running: bool = False
    finished: bool = False
    worker_ident: Optional[int] = None


def _wake_workers_for_gc(
    tasks_queue: queue.Queue[Optional[_ExecutorTask]],
    gc_stop: threading.Event,
    max_workers: int,
) -> None:
    """Wake idle workers without blocking finalization indefinitely on a full queue."""
    gc_stop.set()
    sent = 0
    deadline = time.monotonic() + 1.0
    while sent < max_workers and time.monotonic() < deadline:
        try:
            tasks_queue.put(None, timeout=0.05)
            sent += 1
        except queue.Full:
            # A live worker may free a slot; a permanently hung pool must not
            # make garbage collection block forever. Workers that finish a task
            # also observe gc_stop and exit without requiring a sentinel.
            continue


def _executor_worker_entry(
    exec_ref: weakref.ReferenceType["_DaemonTimeoutExecutor"],
    tasks_queue: queue.Queue[Optional[_ExecutorTask]],
    gc_stop: threading.Event,
) -> None:
    tid = threading.get_ident()
    while not gc_stop.is_set():
        item = tasks_queue.get()
        if item is None:
            tasks_queue.task_done()
            return

        run_task = False
        with item.lock:
            if not item.cancelled:
                item.started = True
                item.worker_ident = tid
                run_task = True

        if not run_task:
            with item.lock:
                item.finished = True
            item.done_event.set()
            tasks_queue.task_done()
            continue

        executor = exec_ref()
        if executor is not None:
            with executor._lock:
                executor._busy_worker_idents.add(tid)
            executor = None

        try:
            item.result_box.append(item.fn())
        except BaseException as exc:  # pragma: no cover - captured onto caller
            item.exc_box[0] = exc
        finally:
            with item.lock:
                item.finished = True
                was_timed_out = item.timed_out_while_running
            executor = exec_ref()
            if executor is not None:
                with executor._lock:
                    executor._busy_worker_idents.discard(tid)
                    executor._stuck_worker_idents.discard(tid)
                    if was_timed_out and item.detector_id:
                        cur = executor._hung_detector_inflight.get(item.detector_id, 0)
                        if cur <= 1:
                            executor._hung_detector_inflight.pop(item.detector_id, None)
                        else:
                            executor._hung_detector_inflight[item.detector_id] = cur - 1
                executor = None
            item.done_event.set()
            item = None
            tasks_queue.task_done()


class _DaemonTimeoutExecutor:
    """
    Bounded admission-controlled timeout executor for detector modules.

    Safeguards against SA-01 & SA-02:
    - Bounded task queue with non-blocking `put_nowait()` admission control.
    - Tracks per-detector in-flight timed-out calls so hung detectors fail fast
      without stacking queued work or exhausting remaining healthy workers, while
      recovering automatically if/when the hung call finishes.
    - Supports `process_isolated=True` / `untrusted=True` detectors in a killable
      child process (`terminate()` / `kill()` on timeout or shutdown).
    - Bounded `shutdown(join_timeout=...)` joins worker threads and reports accurate
      live stuck-worker telemetry while capping global stuck-thread accumulation.
    """

    def __init__(
        self,
        max_workers: int = 4,
        *,
        max_queue_size: Optional[int] = None,
        max_global_stuck_workers: Optional[int] = None,
    ) -> None:
        self._max_workers = max(2, int(max_workers))
        self._max_queue_size = max(
            self._max_workers,
            int(max_queue_size if max_queue_size is not None else self._max_workers * 4),
        )
        self._max_global_stuck_workers = max(
            self._max_workers,
            int(
                max_global_stuck_workers
                if max_global_stuck_workers is not None
                else max(12, self._max_workers * 2)
            ),
        )
        self._tasks: queue.Queue[Optional[_ExecutorTask]] = queue.Queue(
            maxsize=self._max_queue_size
        )
        self._workers: list[threading.Thread] = []
        self._busy_worker_idents: set[int] = set()
        self._stuck_worker_idents: set[int] = set()
        self._retired_stuck_threads: list[threading.Thread] = []
        self._hung_detector_inflight: dict[str, int] = {}
        self._active_procs: set[Any] = set()
        self._worker_seq = 0
        self._rejected_tasks = 0
        self._timed_out_calls = 0
        self._killed_isolated_processes = 0
        self._stuck_workers_at_shutdown = 0
        self._lock = threading.Lock()
        self._closed = False
        self._gc_stop = threading.Event()
        weakref.finalize(
            self,
            _wake_workers_for_gc,
            self._tasks,
            self._gc_stop,
            self._max_workers,
        )

    def _spawn_worker_if_needed_locked(self) -> None:
        if self._closed:
            return
        # Prune any workers that exited unexpectedly
        self._workers = [t for t in self._workers if t.is_alive()]
        idle_workers = max(0, len(self._workers) - len(self._busy_worker_idents))
        pending_needed = self._tasks.qsize() + 1 - idle_workers
        if pending_needed <= 0 or len(self._workers) >= self._max_workers:
            return
        # Prevent unbounded worker thread growth across repeated create/shutdown cycles
        global_stuck = len(_prune_global_stuck_threads())
        if global_stuck + len(self._workers) >= (self._max_global_stuck_workers + self._max_workers):
            return
        self._worker_seq += 1
        t = threading.Thread(
            target=_executor_worker_entry,
            args=(weakref.ref(self), self._tasks, self._gc_stop),
            name=f"sentinel-detector-worker-{self._worker_seq}",
            daemon=True,
        )
        t.start()
        self._workers.append(t)

    def _worker_loop(self) -> None:
        _executor_worker_entry(weakref.ref(self), self._tasks, self._gc_stop)

    def run(
        self,
        fn: Callable[[], Any],
        *,
        timeout: float,
        detector_id: Optional[str] = None,
    ) -> Any:
        task = _ExecutorTask(fn=fn, detector_id=detector_id)
        with self._lock:
            if self._closed:
                self._rejected_tasks += 1
                raise DetectorExecutionRejectedError("Detector executor is shut down.")
            if detector_id and self._hung_detector_inflight.get(detector_id, 0) > 0:
                self._rejected_tasks += 1
                raise DetectorHungError(
                    f"Detector {detector_id!r} still has a timed-out invocation running; failing fast."
                )
            global_stuck = len(_prune_global_stuck_threads())
            if global_stuck >= self._max_global_stuck_workers:
                self._rejected_tasks += 1
                raise DetectorExecutionRejectedError(
                    "Global stuck detector thread cap reached; rejecting execution."
                )
            self._spawn_worker_if_needed_locked()
            try:
                self._tasks.put_nowait(task)
            except queue.Full as exc:
                self._rejected_tasks += 1
                raise DetectorQueueFullError(
                    f"Detector execution queue full (max_queue_size={self._max_queue_size})."
                ) from exc

        if not task.done_event.wait(timeout):
            with task.lock:
                if task.finished:
                    # Completed right as timeout fired
                    if task.exc_box[0] is not None:
                        raise task.exc_box[0]
                    return task.result_box[0] if task.result_box else []
                if task.started:
                    task.timed_out_while_running = True
                    worker_ident = task.worker_ident
                    with self._lock:
                        self._timed_out_calls += 1
                        if worker_ident is not None:
                            self._stuck_worker_idents.add(worker_ident)
                        if detector_id:
                            self._hung_detector_inflight[detector_id] = (
                                self._hung_detector_inflight.get(detector_id, 0) + 1
                            )
                else:
                    task.cancelled = True
                    with self._lock:
                        self._timed_out_calls += 1
            raise TimeoutError(f"Execution exceeded timeout of {timeout:.2f}s")

        if task.exc_box[0] is not None:
            raise task.exc_box[0]
        return task.result_box[0] if task.result_box else []

    def run_process_isolated(
        self,
        detector: Detector,
        context: FileContext,
        *,
        timeout: float,
        detector_id: str,
    ) -> list[DetectionEvidence]:
        with self._lock:
            if self._closed:
                self._rejected_tasks += 1
                raise DetectorExecutionRejectedError("Detector executor is shut down.")
            if len(self._active_procs) >= self._max_workers:
                self._rejected_tasks += 1
                raise DetectorQueueFullError(
                    f"Isolated detector process limit reached (max_workers={self._max_workers})."
                )

        # Strip unpicklable threading primitives from FileContext before crossing process boundary
        snapshot_ctx = FileContext(
            path=context.path,
            file_type=context.file_type,
            size_bytes=context.size_bytes,
            sha256=context.sha256,
            header=context.header,
            yara_enabled=context.yara_enabled,
            behavioral_enabled=context.behavioral_enabled,
            heuristic_sensitivity=context.heuristic_sensitivity,
            cancellation_token=None,
            extra=dict(context.extra),
            content=context.content,
            content_complete=context.content_complete,
            device_id=context.device_id,
            inode=context.inode,
            mtime_ns=context.mtime_ns,
        )

        mp_ctx = multiprocessing.get_context("spawn")
        result_q = mp_ctx.Queue(maxsize=1)
        proc = mp_ctx.Process(
            target=_isolated_detector_worker,
            args=(detector, snapshot_ctx, result_q),
            daemon=True,
        )
        try:
            proc.start()
        except BaseException as exc:
            try:
                result_q.close()
                result_q.cancel_join_thread()
            except Exception:
                pass
            raise DetectorExecutionRejectedError(
                f"Failed to launch isolated detector {detector_id!r}: {exc}"
            ) from exc

        with self._lock:
            if self._closed:
                try:
                    proc.terminate()
                    proc.join(timeout=0.2)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=0.5)
                except Exception:
                    pass
                try:
                    result_q.close()
                    result_q.cancel_join_thread()
                except Exception:
                    pass
                raise DetectorExecutionRejectedError("Detector executor shut down during isolated start.")
            self._active_procs.add(proc)

        try:
            try:
                status, payload = result_q.get(timeout=max(0.01, float(timeout)))
            except queue.Empty as exc:
                with self._lock:
                    self._timed_out_calls += 1
                    self._killed_isolated_processes += 1
                try:
                    if proc.is_alive():
                        proc.terminate()
                        proc.join(timeout=0.25)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=0.5)
                except Exception:
                    pass
                raise TimeoutError(
                    f"Isolated detector {detector_id!r} exceeded timeout of {timeout:.2f}s (process killed)"
                ) from exc

            proc.join(timeout=1.0)
            if status == "err":
                raise RuntimeError(str(payload))
            return list(payload or [])
        finally:
            with self._lock:
                self._active_procs.discard(proc)
            try:
                result_q.close()
                result_q.cancel_join_thread()
            except Exception:
                pass

    def run_detector(
        self,
        detector: Detector,
        context: FileContext,
        *,
        timeout: float,
    ) -> Any:
        det_id = _detector_id_for(detector)
        if bool(getattr(detector, "process_isolated", False) or getattr(detector, "untrusted", False)):
            return self.run_process_isolated(
                detector,
                context,
                timeout=timeout,
                detector_id=det_id,
            )
        return self.run(
            lambda d=detector, ctx=context: d.inspect(ctx),
            timeout=timeout,
            detector_id=det_id,
        )

    def telemetry(self) -> dict[str, Any]:
        with self._lock:
            self._retired_stuck_threads = [t for t in self._retired_stuck_threads if t.is_alive()]
            live_workers = [t for t in self._workers if t.is_alive()]
            stuck_count = len(self._stuck_worker_idents) + len(self._retired_stuck_threads)
            return {
                "max_workers": self._max_workers,
                "max_queue_size": self._max_queue_size,
                "queue_depth": self._tasks.qsize(),
                "live_workers": len(live_workers),
                "active_workers": len(self._busy_worker_idents),
                "stuck_workers": stuck_count,
                "retired_stuck_workers": len(self._retired_stuck_threads),
                "stuck_workers_at_shutdown": self._stuck_workers_at_shutdown,
                "hung_detector_ids": sorted(self._hung_detector_inflight.keys()),
                "active_isolated_processes": len(self._active_procs),
                "rejected_tasks": self._rejected_tasks,
                "timed_out_calls": self._timed_out_calls,
                "killed_isolated_processes": self._killed_isolated_processes,
                "global_stuck_workers": len(_prune_global_stuck_threads()),
                "closed": self._closed,
            }

    def shutdown(self, *, join_timeout: float = 0.5) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                return self.telemetry()
            self._closed = True

            # Drain and fail any unstarted queued tasks so waiters unblock immediately
            while True:
                try:
                    pending = self._tasks.get_nowait()
                except queue.Empty:
                    break
                if pending is not None:
                    with pending.lock:
                        if not pending.started:
                            pending.cancelled = True
                            pending.finished = True
                            pending.exc_box[0] = DetectorExecutionRejectedError(
                                "Executor shut down before task started."
                            )
                    pending.done_event.set()
                self._tasks.task_done()

            workers_snapshot = [t for t in self._workers if t.is_alive()]
            for _ in workers_snapshot:
                try:
                    self._tasks.put_nowait(None)
                except queue.Full:
                    break
            procs_snapshot = list(self._active_procs)

        # Terminate any isolated child processes first
        for proc in procs_snapshot:
            try:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(timeout=0.15)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=0.3)
            except Exception:
                pass

        # Bounded worker join so blocked threads do not hang shutdown
        deadline = time.monotonic() + max(0.0, float(join_timeout))
        still_alive: list[threading.Thread] = []
        for idx, t in enumerate(workers_snapshot):
            remaining = max(0.0, deadline - time.monotonic())
            per_thread = remaining / max(1, len(workers_snapshot) - idx)
            t.join(timeout=per_thread)
            if t.is_alive():
                still_alive.append(t)

        with _GLOBAL_STUCK_LOCK:
            _GLOBAL_STUCK_THREADS[:] = [t for t in _GLOBAL_STUCK_THREADS if t.is_alive()]
            for t in still_alive:
                if t not in _GLOBAL_STUCK_THREADS:
                    _GLOBAL_STUCK_THREADS.append(t)

        with self._lock:
            self._retired_stuck_threads = [
                t for t in (self._retired_stuck_threads + still_alive) if t.is_alive()
            ]
            self._stuck_workers_at_shutdown = len(still_alive)
            self._workers.clear()

        return self.telemetry()


@dataclass
class _DetectorTelemetry:
    detector_id: str
    name: str
    version: str
    capabilities: tuple[str, ...]
    state: DetectorHealthState = DetectorHealthState.READY
    init_error: Optional[str] = None
    last_error: Optional[str] = None
    calls: int = 0
    detections: int = 0
    errors: int = 0
    timeouts: int = 0
    total_latency_ms: float = 0.0
    max_latency_ms: float = 0.0

