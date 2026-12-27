"""Concurrency gates shared by submission and experiment execution."""
import asyncio
from contextlib import asynccontextmanager


class PriorityLock:
    """Semaphore that serves waiting experiments by priority, then in the order they arrived.

    It reads each experiment's priority when a slot frees, not when the wait begins, so a priority changed
    during the wait takes effect.
    """

    def __init__(self, capacity: int = 1):
        self._capacity = capacity
        self._count = 0
        self._waiters: list[tuple[object, asyncio.Future]] = []   # in arrival order

    @asynccontextmanager
    async def acquire(self, experiment=None):
        """Hold one slot. Work that belongs to no waiting experiment passes None and has order 0."""
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._waiters.append((experiment, fut))
        self._wake_next()
        try:
            await fut
            yield
        finally:
            # A task can be cancelled after it was granted a slot but before it resumes. It must still give the
            # slot back. cancel() has no effect on a granted wait, so only a wait without a slot is cancelled here.
            fut.cancel()
            if not fut.cancelled():
                self._count -= 1
            self._wake_next()

    def is_waiting(self, experiment) -> bool:
        """Whether this experiment is waiting here for a slot."""
        return any(waiter is experiment and not fut.done() for waiter, fut in self._waiters)

    def _wake_next(self):
        self._waiters = [waiter for waiter in self._waiters if not waiter[1].done()]
        while self._count < self._capacity and self._waiters:
            # min() returns the first of equals, so arrival order breaks ties.
            chosen = min(self._waiters, key=lambda waiter: 0 if waiter[0] is None else gate_priority(waiter[0]))
            self._waiters.remove(chosen)
            self._count += 1
            chosen[1].set_result(None)


_PRIORITY_DEPLOY = 1


def gate_priority(experiment) -> int:
    """The gate order for an experiment. The arena serves a lower value first."""
    return _PRIORITY_DEPLOY - int(getattr(experiment, "priority", 0) or 0)
