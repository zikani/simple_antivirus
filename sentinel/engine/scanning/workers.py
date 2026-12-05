"""Bounded worker-pool and async batch pipelines for Sentinel Core scanning."""

from __future__ import annotations

import asyncio
import queue
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Callable, Iterable, Iterator, Optional, TypeVar

from sentinel.engine.models import CancellationToken

TItem = TypeVar("TItem")
TPrefetched = TypeVar("TPrefetched")
TResult = TypeVar("TResult")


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
    item_queue: queue.Queue[Optional[TItem]] = queue.Queue(maxsize=max(2, queue_maxsize))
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

    out_queue: queue.Queue[object] = queue.Queue(maxsize=max(8, int(queue_maxsize)))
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
                        prefetch_fn,
                        inspect_fn,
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
