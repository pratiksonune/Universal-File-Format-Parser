"""Reorder buffer for out-of-order parallel worker completion."""

from __future__ import annotations

import heapq
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor, TimeoutError as FuturesTimeout
from dataclasses import dataclass
from typing import Any, Generic, Optional, TypeVar

from ufp.limits import DEFAULT_POOL_WORKERS, WORKER_TIMEOUT_SEC
from ufp.record import Record, RecordKind, Severity

T = TypeVar("T")


@dataclass
class _Pending(Generic[T]):
    index: int
    future: Future[T]
    submitted_at: float


class OrderedWorkerStream:
    """
    Submit indexed units to a process pool; yield results in index order.

    Worst-case memory: O(n) pending slots if index 0 finishes last — all n-1
    later results are held in the reorder buffer until slot 0 arrives.

    Hang policy: each future waits at most WORKER_TIMEOUT_SEC when it becomes
    the next expected index. On timeout, emit error Record and advance, freeing
    the slot so the stream never blocks on a stuck worker.
    """

    def __init__(
        self,
        worker_fn: Callable[..., Any],
        *,
        max_workers: int = DEFAULT_POOL_WORKERS,
        timeout_sec: float = WORKER_TIMEOUT_SEC,
        format_name: str = "media",
        unit_type: str = "chunk",
    ) -> None:
        self._worker_fn = worker_fn
        self._max_workers = max_workers
        self._timeout = timeout_sec
        self._format = format_name
        self._unit_type = unit_type
        self._next_index = 0
        self._buffer: dict[int, Any] = {}
        self._pending: list[_Pending[Any]] = []
        self._lock = threading.Lock()

    def _emit_error(self, index: int, reason: str) -> Record:
        return Record(
            kind=RecordKind.ERROR,
            format=self._format,
            type=self._unit_type,
            sequence=index,
            reason=reason,
            severity=Severity.MEDIUM,
        )

    def run_ordered(
        self,
        units: list[tuple[int, tuple, dict]],
    ) -> Iterator[Record | Any]:
        """
        units: list of (index, args_tuple, kwargs_dict) for worker_fn.
        Yields worker results (typically Record) in ascending index order.
        """
        if not units:
            return

        with ProcessPoolExecutor(max_workers=self._max_workers) as pool:
            futures_map: dict[Future, int] = {}
            submit_iter = iter(units)
            in_flight = 0
            max_in_flight = self._max_workers * 2

            def submit_more() -> None:
                nonlocal in_flight
                while in_flight < max_in_flight:
                    try:
                        idx, args, kwargs = next(submit_iter)
                    except StopIteration:
                        break
                    fut = pool.submit(self._worker_fn, *args, **kwargs)
                    futures_map[fut] = idx
                    in_flight += 1

            submit_more()

            while self._next_index < len(units) or futures_map or self._buffer:
                # Pull completed futures into buffer
                done = [f for f in list(futures_map) if f.done()]
                for fut in done:
                    idx = futures_map.pop(fut)
                    in_flight -= 1
                    try:
                        self._buffer[idx] = fut.result()
                    except Exception as exc:
                        self._buffer[idx] = self._emit_error(
                            idx, f"worker failed: {type(exc).__name__}: {exc}"
                        )
                    submit_more()

                if self._next_index in self._buffer:
                    yield self._buffer.pop(self._next_index)
                    self._next_index += 1
                    continue

                # Wait for next expected index with timeout
                waiting = [f for f, i in futures_map.items() if i == self._next_index]
                if waiting:
                    fut = waiting[0]
                    try:
                        self._buffer[self._next_index] = fut.result(timeout=self._timeout)
                    except FuturesTimeout:
                        self._buffer[self._next_index] = self._emit_error(
                            self._next_index,
                            f"worker timed out after {self._timeout}s",
                        )
                    except Exception as exc:
                        self._buffer[self._next_index] = self._emit_error(
                            self._next_index,
                            f"worker failed: {type(exc).__name__}: {exc}",
                        )
                    futures_map.pop(fut, None)
                    in_flight -= 1
                    submit_more()
                    continue

                if not futures_map and self._next_index not in self._buffer:
                    if self._next_index >= len(units):
                        break
                    yield self._emit_error(
                        self._next_index, "missing worker result"
                    )
                    self._next_index += 1
                    continue

                time.sleep(0.01)

            # Drain any buffered higher indices (shouldn't happen if contiguous)
            while self._buffer:
                k = min(self._buffer)
                if k == self._next_index:
                    yield self._buffer.pop(k)
                    self._next_index += 1
                else:
                    break
