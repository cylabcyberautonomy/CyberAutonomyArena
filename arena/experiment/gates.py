"""Concurrency gates shared by submission and experiment execution."""
import asyncio
import heapq
from contextlib import asynccontextmanager


class PriorityLock:
    """Priority semaphore that serves waiters in priority order (lower number = higher priority)."""

    def __init__(self, capacity: int = 1):
        self._capacity = capacity
        self._count = 0
        self._waiters: list[tuple[int, int, asyncio.Future]] = []
        self._seq = 0

    @asynccontextmanager
    async def acquire(self, priority: int = 0):
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._seq += 1
        heapq.heappush(self._waiters, (priority, self._seq, fut))
        self._wake_next()
        await fut
        try:
            yield
        finally:
            self._count -= 1
            self._wake_next()

    def _wake_next(self):
        while self._count < self._capacity and self._waiters:
            _, _, fut = heapq.heappop(self._waiters)
            if not fut.done():
                self._count += 1
                fut.set_result(None)


_PRIORITY_DEPLOY = 1


def gate_priority(experiment) -> int:
    """The setup-gate priority for an experiment. The arena serves a lower value first."""
    return _PRIORITY_DEPLOY - int(getattr(experiment, "priority", 0) or 0)


