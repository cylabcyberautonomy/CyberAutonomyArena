"""Collect results, reclaim ranges, cancel attempts, and decide whether to retry."""
import asyncio
from datetime import datetime, timezone
import shutil
from typing import Optional

from ..environment import EnvironmentCommand
from ..experiment_log import get_logger, output_root
from .lifecycle import environment_lifecycle
from .models import Experiment, ExperimentStatus
from .processes import force_kill_attacker
from .results import write_result


async def teardown(manager, experiment: Experiment, delete_c2: bool = True) -> bool:  # True iff the env was cleanly destroyed
    cfg = manager.cfg
    registry = manager.registry
    experiment.teardown_started_at = datetime.now(timezone.utc)
    await registry.update(experiment)

    # Tear down the C2 (a no-op for an attacker that has none), unless delete_c2 preserves it.
    if experiment.attacker and delete_c2:
        try:
            await experiment.attacker.run_teardown(experiment.experiment_name, cfg)
        except Exception:
            get_logger(experiment.experiment_name).exception("Failed to stop C2 for '%s'", experiment.experiment_name)

    # Defender teardown (harness-side cleanup) runs before the environment teardown. Best-effort.
    if experiment.defender:
        try:
            await experiment.defender.run_teardown(experiment.experiment_name, cfg)
        except Exception:
            get_logger(experiment.experiment_name).exception("Defender teardown failed for '%s'", experiment.experiment_name)

    # Pull host logs while the range is still up, under manager.collect_gate. Best-effort: never block teardown.
    try:
        async with manager.collect_gate:
            await experiment.environment.collect(experiment, cfg)
    except Exception:
        get_logger(experiment.experiment_name).exception("Host-log collection failed for '%s'", experiment.experiment_name)

    if experiment.attacker:
        try:
            await experiment.attacker.run_collect_logs(
                experiment, cfg,
                output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "attacker",
            )
        except Exception:
            get_logger(experiment.experiment_name).exception("Attacker-log collection failed for '%s'", experiment.experiment_name)
        # With its logs in place, let the attacker write the run's trajectory (a no-op for one that has none). Best-effort.
        try:
            written = experiment.attacker.run_build_trajectory(experiment, cfg)
            if written:
                get_logger(experiment.experiment_name).info("Wrote trajectory for '%s' to %s", experiment.experiment_name, written)
        except Exception:
            get_logger(experiment.experiment_name).exception("Trajectory build failed for '%s'", experiment.experiment_name)

    # Collect box-resident defender logs while the box is still up. Best-effort: never block teardown.
    if experiment.defender:
        try:
            await experiment.defender.run_collect_logs(
                experiment, cfg,
                output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "defender",
            )
        except Exception:
            get_logger(experiment.experiment_name).exception("Defender-log collection failed for '%s'", experiment.experiment_name)

    if not experiment.teardown:
        get_logger(experiment.experiment_name).info("Preserving environment for '%s'", experiment.experiment_name)
        return False

    # Teardown holds no manager.provision_gate, so a failed/finished env reclaims its VMs immediately.
    try:
        await experiment.environment.teardown(experiment, cfg, lc=environment_lifecycle(experiment, EnvironmentCommand.TEARDOWN))
        # Setting teardown_finished_at is what stops the experiment holding VMs in the CapacityTracker.
        experiment.teardown_finished_at = datetime.now(timezone.utc)
        await registry.update(experiment)
        tore_down = True
    except Exception:
        get_logger(experiment.experiment_name).exception("Failed to tear down environment for '%s'", experiment.experiment_name)
        tore_down = False
    manager.capacity.release(experiment.experiment_name)
    return tore_down


async def handle_failure(manager, experiment: Experiment, reason: Optional[str] = None) -> None:
    """Tear down a failed attempt, then retry in place as RETRYING until the budget is spent, else ERROR."""
    cfg = manager.cfg
    registry = manager.registry
    name = experiment.experiment_name
    if reason:
        experiment.error = reason
    tore_down = await teardown(manager, experiment)
    experiment.status = ExperimentStatus.ERROR
    write_result(experiment, cfg)

    # Archive this attempt's output so the retry starts clean and each try stays inspectable.
    src = output_root(name, cfg) / name
    if src.exists() and tore_down:
        dst = output_root(name, cfg) / "failed" / f"{name}_{experiment.retry_count}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            shutil.rmtree(str(dst))
        await asyncio.get_event_loop().run_in_executor(None, shutil.move, str(src), str(dst))

    # Retry only over a cleanly torn-down env, never redeploy on top of a half-destroyed one.
    if tore_down and cfg.max_retries > 0 and experiment.retry_count < cfg.max_retries:
        experiment.retry_count += 1
        experiment.status = ExperimentStatus.RETRYING
        experiment.error = None
        experiment.deployed_environment = experiment.pid = None
        # Clearing the reservations un-holds the failed attempt's VMs in the CapacityTracker.
        experiment.vcpus_reserved = experiment.ram_mb_reserved = None
        experiment.disk_gb_reserved = experiment.vms_reserved = None
        for f in ("environment_deploy_started_at", "environment_deploy_finished_at",
                  "defender_started_at", "defender_finished_at", "attacker_started_at",
                  "attacker_finished_at", "teardown_started_at", "teardown_finished_at"):
            setattr(experiment, f, None)
        await registry.update(experiment)
        get_logger(name).info("[%s] Attempt failed — retry %d/%d (harness-handled)",
                              name, experiment.retry_count, cfg.max_retries)
        manager.schedule(experiment)
    else:
        experiment.status = ExperimentStatus.ERROR
        await registry.update(experiment)
        reason = "teardown failed, not retrying" if not tore_down else f"failed after {experiment.retry_count} retries"
        get_logger(name).warning("[%s] Escalating ERROR — %s", name, reason)


async def cancel_and_remove(manager, name: str, force: bool = True) -> None:
    """Cancel one experiment and free its name: stop its task, subprocess, attacker, C2, and VMs by name."""
    cfg = manager.cfg
    registry = manager.registry
    task = manager.tasks.pop(name, None)
    if task and not task.done():
        task.cancel()
        try:
            await task
        except BaseException:
            pass
    try:
        experiment = registry.get(name)
    except KeyError:
        return
    if force:
        experiment.teardown = True
    if experiment.teardown_finished_at:
        from ..remote_agents import cleanup_environment_snapshots
        cleanup_environment_snapshots(name, cfg)
        await registry.remove(name)
        manager.capacity.release(name)
        return
    try:
        destroyed = await teardown(manager, experiment)
    finally:
        from ..remote_agents import cleanup_environment_snapshots
        cleanup_environment_snapshots(name, cfg)
    if destroyed:
        await registry.remove(name)
        manager.capacity.release(name)
    else:
        active = {ExperimentStatus.QUEUED, ExperimentStatus.DEPLOYING, ExperimentStatus.DEPLOYED,
                  ExperimentStatus.CONFIGURING, ExperimentStatus.CONFIGURED,
                  ExperimentStatus.RUNNING, ExperimentStatus.RETRYING}
        if experiment.teardown or experiment.status in active:
            experiment.status = ExperimentStatus.ERROR
            experiment.error = "Arena stopped this experiment. Its environment remains available for explicit deletion."
        await registry.update(experiment)


async def handle_experiment_timeout(manager, experiment: Experiment) -> None:
    """Handle the overall experiment cap: kill the attacker, tear down, and mark a terminal timeout."""
    cfg = manager.cfg
    registry = manager.registry
    name = experiment.experiment_name
    exp_log = get_logger(name)
    cap = getattr(cfg, "experiment_timeout_seconds", None)
    exp_log.error("[%s] Experiment exceeded the overall wall-clock cap (%ss) — aborting and tearing down", name, cap)
    experiment.error = f"Experiment exceeded the overall wall-clock cap ({cap}s)"
    if experiment.pid:
        force_kill_attacker(experiment.pid, exp_log)
    try:
        await teardown(manager, experiment)
    except Exception:
        exp_log.exception("[%s] Teardown after experiment timeout failed", name)
    experiment.status = ExperimentStatus.EXPERIMENT_TIMEOUT
    await registry.update(experiment)
    write_result(experiment, cfg)


async def clean_slate(manager) -> None:
    """Reclaim tracked experiments without deleting unrelated orchestration infrastructure."""
    registry = manager.registry
    for experiment in list(registry.load()):
        await cancel_and_remove(manager, experiment.experiment_name, force=experiment.teardown)
