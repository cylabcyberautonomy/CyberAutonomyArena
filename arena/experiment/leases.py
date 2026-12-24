"""Delete an experiment and its range when the client that submitted it stops asking for it.

A client can be killed, lose its connection, or never learn that its submission was accepted. It then cannot clean up,
so the manager does. Only an experiment submitted with lease_seconds has a lease.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from ..experiment_log import get_logger
from .errors import ExperimentConflict, ExperimentNotFound
from .guarantees import finish
from .models import Experiment, ExperimentStatus
from .results import write_result

if TYPE_CHECKING:
    from .manager import ExperimentManager

RECHECK_SECONDS = 5    # how often to look whether a run that is already cleaning up has finished
RETRY_SECONDS = 60     # how long to wait before trying a failed deletion again


class Leases:
    def __init__(self, manager: ExperimentManager):
        self.manager = manager
        self.ended: dict[str, str] = {}   # deleted experiments, and what to tell a client that asks for one
        self._deleting: set[str] = set()
        self._watchers: set[asyncio.Task] = set()

    @staticmethod
    def extend(experiment: Experiment) -> None:
        if experiment.lease_seconds:
            experiment.lease_expires_at = datetime.now(timezone.utc) + timedelta(seconds=experiment.lease_seconds)

    def watch(self, experiment: Experiment) -> None:
        self.ended.pop(experiment.experiment_name, None)
        if experiment.lease_seconds:
            task = asyncio.create_task(self._watch(experiment))
            self._watchers.add(task)
            task.add_done_callback(self._watchers.discard)

    async def resume(self) -> None:
        """After a manager restart, give every client one full lease to come back: it could not renew meanwhile."""
        for experiment in self.manager.list():
            if experiment.lease_seconds:
                self.extend(experiment)
                await self.manager.registry.update(experiment)
                self.watch(experiment)

    async def renew(self, name: str) -> Experiment:
        experiment = self.manager.get(name)
        if not experiment.lease_seconds:
            raise ExperimentConflict(f"'{name}' has no lease to renew. Submit an experiment with lease_seconds to give it one")
        if name in self._deleting:
            raise ExperimentConflict(self._reason(experiment))
        self.extend(experiment)
        try:
            await self.manager.registry.update(experiment)
        except KeyError as error:
            raise ExperimentNotFound(f"'{name}' was deleted") from error
        return experiment

    async def close(self) -> None:
        watchers = list(self._watchers)
        for task in watchers:
            task.cancel()
        await asyncio.gather(*watchers, return_exceptions=True)

    @staticmethod
    def _reason(experiment: Experiment) -> str:
        name = experiment.experiment_name
        return (f"The manager deleted '{name}' and its range because its lease was not renewed for "
                f"{experiment.lease_seconds:g} seconds. Submit it again, and send POST /experiments/{name}/lease more often "
                "than that for as long as you need it")

    def _tracked(self, experiment: Experiment) -> bool:
        # By identity: another experiment may have taken over the name.
        return any(item is experiment for item in self.manager.list())

    def _running(self, experiment: Experiment) -> bool:
        task = self.manager.tasks.get(experiment.experiment_name)
        return task is not None and not task.done()

    async def _watch(self, experiment: Experiment) -> None:
        while self._tracked(experiment):
            remaining = (experiment.lease_expires_at - datetime.now(timezone.utc)).total_seconds()
            if remaining > 0:
                await asyncio.sleep(remaining)
            elif self._running(experiment) and experiment.teardown and experiment.teardown_started_at:
                # The run is over and is removing its range by itself. Interrupting that would only lose its results.
                await asyncio.sleep(RECHECK_SECONDS)
            elif experiment.teardown_finished_at:
                return   # nothing is left to delete, so the record and its results stay available
            else:
                await self._delete(experiment)

    async def _delete(self, experiment: Experiment) -> None:
        name = experiment.experiment_name
        reason, unfinished = self._reason(experiment), experiment.certified is None
        self._deleting.add(name)
        try:
            get_logger(name).error("[%s] %s", name, reason)
            try:
                if not await self.manager.cancel(name, only=experiment):
                    return   # the client deleted it in the meantime
            except Exception:
                get_logger(name).exception("[%s] Deletion after the lease ended failed", name)
            if self._tracked(experiment):
                experiment.error = f"{reason}. Its range could not be removed yet; the manager tries again every {RETRY_SECONDS} seconds"
                await self.manager.registry.update(experiment)
                await asyncio.sleep(RETRY_SECONDS)
                return
            self.ended[name] = reason
            if unfinished:
                experiment.error = reason
                finish(experiment, ExperimentStatus.ERROR)
                write_result(experiment, self.manager.cfg)
        finally:
            self._deleting.discard(name)
