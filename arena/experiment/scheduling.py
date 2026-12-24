"""Priority gates and the overall experiment time limit."""
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from .cleanup import handle_experiment_timeout, handle_failure
from .execution import run_experiment
from .gates import gate_priority
from .models import Experiment, ExperimentStatus
from ..experiment_log import get_logger

if TYPE_CHECKING:
    from .manager import ExperimentManager


async def run_experiment_gated(manager: ExperimentManager, experiment: Experiment) -> None:
    """Run an experiment under the active-concurrency cap, priority-ordered, releasing the slot on every exit."""
    cfg = manager.cfg
    try:
        async with manager.inflight_gate.acquire(gate_priority(experiment)):
            timeout = getattr(cfg, "experiment_timeout_seconds", None)
            if not timeout:
                await run_experiment(manager, experiment)
                return
            # Overall wall-clock backstop: a stuck plugin can't run forever. The clock starts when the network
            # starts deploying, so time spent queued for machines does not count.
            loop = asyncio.get_running_loop()
            try:
                async with asyncio.timeout(None) as limit:
                    await run_experiment(manager, experiment,
                                         on_deploy=lambda: limit.reschedule(loop.time() + timeout))
            except TimeoutError:
                if not limit.expired():
                    raise
                await handle_experiment_timeout(manager, experiment)

    except Exception as error:
        get_logger(experiment.experiment_name).exception("Unexpected experiment failure")
        await handle_failure(manager, experiment, f"Experiment failed — {error}")
    finally:
        if experiment.status != ExperimentStatus.RETRYING:
            from ..remote_agents import cleanup_environment_snapshots
            cleanup_environment_snapshots(experiment.experiment_name, cfg,
                keep_environment=bool(experiment.environment_deploy_started_at and not experiment.teardown_finished_at))
