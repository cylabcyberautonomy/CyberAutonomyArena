"""Priority gates and the overall experiment time limit."""
import asyncio

from .cleanup import handle_experiment_timeout
from .execution import run_experiment
from .models import Experiment

from .gates import gate_priority


async def run_experiment_gated(manager, experiment: Experiment) -> None:
    """Run an experiment under the active-concurrency cap, priority-ordered, releasing the slot on every exit."""
    cfg = manager.cfg
    async with manager.inflight_gate.acquire(gate_priority(experiment)):
        timeout = getattr(cfg, "experiment_timeout_seconds", None)
        if not timeout:
            await run_experiment(manager, experiment)
            return
        # Overall wall-clock backstop: bound the whole lifecycle so a total hang can't run forever.
        try:
            await asyncio.wait_for(run_experiment(manager, experiment), timeout)
        except asyncio.TimeoutError:
            await handle_experiment_timeout(manager, experiment)
