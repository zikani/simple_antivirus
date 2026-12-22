"""Bounded worker-pool and async batch pipelines for Sentinel Core scanning."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
import ctypes
import queue
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Callable, Iterable, Iterator, Optional, TypeVar

from sentinel.engine.models import CancellationToken

TItem = TypeVar("TItem")
TPrefetched = TypeVar("TPrefetched")
TResult = TypeVar("TResult")

_BACKPRESSURE_LOCK = threading.Lock()
_BACKPRESSURE_STATE: dict[str, int] = {
    "queue_full_events": 0,
    "backpressure_waits": 0,
    "last_queue_capacity": 0,
}


def _record_queue_full(*, capacity: int = 0) -> None:
    with _BACKPRESSURE_LOCK:
        _BACKPRESSURE_STATE["queue_full_events"] += 1
        _BACKPRESSURE_STATE["backpressure_waits"] += 1
        if capacity > 0:
            _BACKPRESSURE_STATE["last_queue_capacity"] = int(capacity)


def _record_queue_capacity(capacity: int) -> None:
    with _BACKPRESSURE_LOCK:
        _BACKPRESSURE_STATE["last_queue_capacity"] = int(capacity)


def get_pipeline_backpressure_metrics() -> dict[str, int]:
    """Return a thread-safe snapshot of bounded-queue saturation/backpressure counters."""
    with _BACKPRESSURE_LOCK:
        return dict(_BACKPRESSURE_STATE)


def reset_pipeline_backpressure_metrics() -> None:
    """Reset pipeline backpressure counters (primarily for tests)."""
    with _BACKPRESSURE_LOCK:
        _BACKPRESSURE_STATE["queue_full_events"] = 0
        _BACKPRESSURE_STATE["backpressure_waits"] = 0
        _BACKPRESSURE_STATE["last_queue_capacity"] = 0


@contextmanager
def apply_background_priority(enabled: bool = True) -> Iterator[str]:
    """Best-effort OS-level background thread CPU/I/O priority lowering within worker scope.

    On Windows uses ``SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN)``
    (lowering both thread CPU & disk I/O priority) and restores with ``THREAD_MODE_BACKGROUND_END``.
    On Linux attempts per-thread ``ioprio_set(IOPRIO_WHO_PROCESS, 0, idle)`` and restores normal
    scheduling on exit without permanently lowering whole-process ``nice``.
    Returns a descriptive mode string so callers/tests can inspect active throttling strategy.
    """
    if not enabled:
        yield "normal"
        return

    mode = "cooperative_yield"
    restore_win32: Optional[tuple[object, object, int]] = None
    restore_linux_ioprio: Optional[tuple[object, int]] = None

    if sys.platform == "win32":
        THREAD_MODE_BACKGROUND_BEGIN = 0x00010000
        THREAD_MODE_BACKGROUND_END = 0x00020000
        THREAD_PRIORITY_BELOW_NORMAL = -1
        THREAD_PRIORITY_NORMAL = 0
        try:
            k32 = ctypes.windll.kernel32
            hthread = k32.GetCurrentThread()
            if k32.SetThreadPriority(hthread, THREAD_MODE_BACKGROUND_BEGIN):
                mode = "windows_thread_background_mode"
                restore_win32 = (k32, hthread, THREAD_MODE_BACKGROUND_END)
            elif k32.SetThreadPriority(hthread, THREAD_PRIORITY_BELOW_NORMAL):
                mode = "windows_thread_below_normal"
                restore_win32 = (k32, hthread, THREAD_PRIORITY_NORMAL)
        except (AttributeError, OSError):
            pass
    elif sys.platform.startswith("linux"):
        # Linux per-thread ioprio_set syscall (x86_64=251, aarch64=30); ignore gracefully elsewhere
        try:
            import platform

            nr_map = {"x86_64": 251, "amd64": 251, "aarch64": 30, "arm64": 30}
            syscall_nr = nr_map.get(platform.machine().lower())
            if syscall_nr is not None:
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                IOPRIO_WHO_PROCESS = 1
                IOPRIO_CLASS_IDLE = 3
                IOPRIO_CLASS_BE = 2
                IOPRIO_PRIO_VALUE_IDLE = (IOPRIO_CLASS_IDLE << 13) | 0
                IOPRIO_PRIO_VALUE_DEFAULT = (IOPRIO_CLASS_BE << 13) | 4
                rc = libc.syscall(syscall_nr, IOPRIO_WHO_PROCESS, 0, IOPRIO_PRIO_VALUE_IDLE)
                if rc == 0:
                    mode = "linux_ioprio_idle"
                    restore_linux_ioprio = (libc, syscall_nr, IOPRIO_WHO_PROCESS, IOPRIO_PRIO_VALUE_DEFAULT)
        except (OSError, AttributeError):
            pass

    try:
        yield mode
    finally:
        if restore_win32 is not None:
            k32, hthread, reset_val = restore_win32
            try:
                k32.SetThreadPriority(hthread, reset_val)
            except (AttributeError, OSError):
                pass
        if restore_linux_ioprio is not None:
            libc, syscall_nr, who_proc, default_prio = restore_linux_ioprio
            try:
                libc.syscall(syscall_nr, who_proc, 0, default_prio)
            except OSError:
                pass


def run_bounded_pipeline(
    items: Iterable[TItem],
    worker_fn: Callable[[TItem], TResult],
    *,
    max_workers: int = 4,
    queue_maxsize: int = 256,
    cancellation_token: Optional[CancellationToken] = None,
) -> Iterator[TResult]:
    """
    Execute worker_fn across a bounded stream of items without materializing the input iterable.

    Memory remains O(max_workers + queue_maxsize) regardless of total directory size.
    """
    max_in_flight = max(1, min(queue_maxsize, max_workers * 4))
    eff_maxsize = max(2, queue_maxsize)
    _record_queue_capacity(eff_maxsize)
    item_queue: queue.Queue[Optional[TItem]] = queue.Queue(maxsize=eff_maxsize)
    producer_error: list[BaseException] = []

    def _producer() -> None:
        try:
            for item in items:
                if cancellation_token and cancellation_token.is_cancelled:
                    break
                while True:
                    if cancellation_token and cancellation_token.is_cancelled:
                        return
                    try:
                        item_queue.put(item, timeout=0.05)
                        break
                    except queue.Full:
                        _record_queue_full(capacity=eff_maxsize)
                        continue
        except BaseException as exc:  # pragma: no cover
            producer_error.append(exc)
        finally:
            # Always unblock consumer
            while True:
                try:
                    item_queue.put(None, timeout=0.05)
                    break
                except queue.Full:
                    if cancellation_token and cancellation_token.is_cancelled:
                        break

    producer_thread = threading.Thread(
        target=_producer, name="sentinel-traversal-producer", daemon=True
    )
    producer_thread.start()

    in_flight: set[Future[TResult]] = set()
    producer_done = False

    with ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="sentinel-scan") as pool:
        try:
            while not producer_done or in_flight:
                while not producer_done and len(in_flight) < max_in_flight:
                    if cancellation_token and cancellation_token.is_cancelled:
                        producer_done = True
                        break
                    try:
                        nxt = item_queue.get(timeout=0.05)
                    except queue.Empty:
                        if not producer_thread.is_alive():
                            producer_done = True
                        break
                    if nxt is None:
                        producer_done = True
                        break
                    in_flight.add(pool.submit(worker_fn, nxt))

                if in_flight:
                    done, pending = wait(in_flight, timeout=0.05, return_when=FIRST_COMPLETED)
                    in_flight = set(pending)
                    for fut in done:
                        yield fut.result()

                if cancellation_token and cancellation_token.is_cancelled:
                    for fut in list(in_flight):
                        fut.cancel()
                    in_flight.clear()
                    break
        finally:
            producer_thread.join(timeout=1.0)

    if producer_error:
        raise producer_error[0]


def _iter_batches(
    items: Iterable[TItem],
    batch_size: int,
    cancellation_token: Optional[CancellationToken],
) -> Iterator[list[TItem]]:
    batch: list[TItem] = []
    size = max(1, int(batch_size))
    for item in items:
        if cancellation_token and cancellation_token.is_cancelled:
            break
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


async def _drive_async_batches(
    batches: Iterable[list[TItem]],
    prefetch_fn: Callable[[TItem], TPrefetched],
    inspect_fn: Callable[[TPrefetched], TResult],
    io_pool: ThreadPoolExecutor,
    cpu_pool: ThreadPoolExecutor,
    out_queue: queue.Queue[object],
    sentinel: object,
    *,
    max_in_flight_batches: int,
    cancellation_token: Optional[CancellationToken],
    batch_pause_seconds: float,
) -> None:
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(max(1, max_in_flight_batches))

    async def _process_batch(batch: list[TItem]) -> None:
        try:
            prefetched = await asyncio.gather(
                *(loop.run_in_executor(io_pool, prefetch_fn, item) for item in batch)
            )
            inspected = await asyncio.gather(
                *(loop.run_in_executor(cpu_pool, inspect_fn, prep) for prep in prefetched)
            )
            for res in inspected:
                while True:
                    try:
                        out_queue.put(res, timeout=0.05)
                        break
                    except queue.Full:
                        _record_queue_full(capacity=out_queue.maxsize)
                        await asyncio.sleep(0.01)
            if batch_pause_seconds > 0.0 and not (cancellation_token and cancellation_token.is_cancelled):
                await asyncio.sleep(batch_pause_seconds)
        finally:
            sem.release()

    tasks: list[asyncio.Task[None]] = []
    try:
        for batch in batches:
            if cancellation_token and cancellation_token.is_cancelled:
                break
            await sem.acquire()
            if cancellation_token and cancellation_token.is_cancelled:
                sem.release()
                break
            tasks.append(asyncio.create_task(_process_batch(batch)))
        if tasks:
            await asyncio.gather(*tasks)
    finally:
        while True:
            try:
                out_queue.put(sentinel, timeout=0.05)
                break
            except queue.Full:
                await asyncio.sleep(0.01)


def run_async_batch_pipeline(
    items: Iterable[TItem],
    prefetch_fn: Callable[[TItem], TPrefetched],
    inspect_fn: Callable[[TPrefetched], TResult],
    *,
    max_workers: int = 4,
    io_workers: Optional[int] = None,
    batch_size: int = 16,
    queue_maxsize: int = 256,
    cancellation_token: Optional[CancellationToken] = None,
    low_priority: bool = False,
) -> Iterator[TResult]:
    """
    Two-stage decoupled async batch pipeline:
      1) Asynchronous I/O prefetch pool reads file snapshots in bounded batches.
      2) CPU detector/evaluation worker pool consumes ready snapshots without blocking on disk I/O.
    Memory stays strictly O(batch_size * max_in_flight + queue_maxsize).
    """
    eff_cpu = max(1, int(max_workers))
    eff_io = max(1, min(8, int(io_workers if io_workers is not None else max(2, eff_cpu))))
    eff_batch = max(1, min(64, int(batch_size)))
    max_in_flight_batches = max(2, min(4, max(2, eff_cpu // 2)))
    batch_pause_seconds = 0.005 if low_priority else 0.0

    def _throttled_prefetch(item: TItem) -> TPrefetched:
        if not low_priority:
            return prefetch_fn(item)
        with apply_background_priority(True):
            return prefetch_fn(item)

    def _throttled_inspect(prep: TPrefetched) -> TResult:
        if not low_priority:
            return inspect_fn(prep)
        with apply_background_priority(True):
            return inspect_fn(prep)

    eff_out_size = max(8, int(queue_maxsize))
    _record_queue_capacity(eff_out_size)
    out_queue: queue.Queue[object] = queue.Queue(maxsize=eff_out_size)
    sentinel = object()
    driver_error: list[BaseException] = []

    def _runner() -> None:
        with (
            ThreadPoolExecutor(max_workers=eff_io, thread_name_prefix="sentinel-io") as io_pool,
            ThreadPoolExecutor(max_workers=eff_cpu, thread_name_prefix="sentinel-cpu") as cpu_pool,
        ):
            batches = _iter_batches(items, eff_batch, cancellation_token)
            try:
                asyncio.run(
                    _drive_async_batches(
                        batches,
                        _throttled_prefetch,
                        _throttled_inspect,
                        io_pool,
                        cpu_pool,
                        out_queue,
                        sentinel,
                        max_in_flight_batches=max_in_flight_batches,
                        cancellation_token=cancellation_token,
                        batch_pause_seconds=batch_pause_seconds,
                    )
                )
            except BaseException as exc:  # pragma: no cover
                driver_error.append(exc)
                while True:
                    try:
                        out_queue.put(sentinel, timeout=0.05)
                        break
                    except queue.Full:
                        if cancellation_token and cancellation_token.is_cancelled:
                            break
                        time.sleep(0.01)

    coord = threading.Thread(target=_runner, name="sentinel-async-coordinator", daemon=True)
    coord.start()
    try:
        while True:
            item = out_queue.get()
            if item is sentinel:
                break
            yield item  # type: ignore[misc]
    finally:
        coord.join(timeout=2.0)

    if driver_error:
        raise driver_error[0]
