"""Bounded worker-pool pipeline for Sentinel Core scanning."""

from __future__ import annotations

import queue
import threading
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Callable, Iterable, Iterator, Optional, TypeVar

from sentinel.engine.models import CancellationToken

TItem = TypeVar("TItem")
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
