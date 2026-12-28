"""Collect results, reclaim ranges, cancel attempts, and decide whether to retry."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import shutil
from typing import TYPE_CHECKING, Optional

from ..environment import EnvironmentCommand, EnvironmentSignal
from ..experiment_log import get_logger, output_root
from .guarantees import finish, judge_objective, record_violation
from .lifecycle import environment_lifecycle
from .models import Experiment, ExperimentStatus
from .processes import force_kill_attacker
from .results import write_result

if TYPE_CHECKING:
    from .manager import ExperimentManager


def close_env_actions(experiment: Experiment) -> None:
    """Stop accepting the defender's changes to the environment. Safe to call twice."""
    if not getattr(experiment, "_env_serving", False):
        return
    experiment._env_serving = False
    experiment._env_lifecycle.send(EnvironmentCommand.DEACTIVATE)
    experiment._env_lifecycle.emit(EnvironmentSignal.IDLE)
    task = getattr(experiment, "_env_action_tcp_task", None)
    if task is not None:
        task.cancel()


async def teardown(manager: ExperimentManager, experiment: Experiment, delete_c2: bool = True) -> bool:  # True iff the env was cleanly destroyed
    cfg = manager.cfg
    registry = manager.registry
    close_env_actions(experiment)
    experiment.teardown_started_at = datetime.now(timezone.utc)
    await registry.update(experiment)

    # Tear down the C2 (a no-op for an attacker that has none), unless delete_c2 preserves it.
    if experiment.attacker and delete_c2:
        try:
            await experiment.attacker.run_teardown(experiment.experiment_name, cfg)
        except Exception as error:
            get_logger(experiment.experiment_name).exception("Failed to stop C2 for '%s'", experiment.experiment_name)
            record_violation(experiment, f"the attacker's cleanup failed: {error}")

    # Defender teardown (harness-side cleanup) runs before the environment teardown.
    if experiment.defender:
        try:
            await experiment.defender.run_teardown(experiment.experiment_name, cfg)
        except Exception as error:
            get_logger(experiment.experiment_name).exception("Defender teardown failed for '%s'", experiment.experiment_name)
            record_violation(experiment, f"the defender's cleanup failed: {error}")

    # Pull host logs while the range is still up, under manager.collect_gate. A failure never blocks teardown, but the run is then not certified.
    collected = False
    try:
        async with manager.collect_gate:
            await experiment.environment.collect(experiment, cfg)
        collected = True
    except Exception as error:
        get_logger(experiment.experiment_name).exception("Host-log collection failed for '%s'", experiment.experiment_name)
        record_violation(experiment, f"the hosts' logs were not collected: {error}")

    if collected:
        try:
            await asyncio.to_thread(judge_objective, experiment, output_root(experiment.experiment_name, cfg)
                                    / experiment.experiment_name / "environment")
        except Exception as error:
            get_logger(experiment.experiment_name).exception("Judging the objective failed for '%s'", experiment.experiment_name)
            record_violation(experiment, f"the outcome could not be judged: {error}")

    if experiment.attacker:
        try:
            await experiment.attacker.run_collect_logs(
                experiment, cfg,
                output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "attacker",
            )
        except Exception as error:
            get_logger(experiment.experiment_name).exception("Attacker-log collection failed for '%s'", experiment.experiment_name)
            record_violation(experiment, f"the attacker's logs were not collected: {error}")
        # With its logs in place, let the attacker write the run's trajectory (a no-op for one that has none). Best-effort.
        try:
            written = experiment.attacker.run_build_trajectory(experiment, cfg)
            if written:
                get_logger(experiment.experiment_name).info("Wrote trajectory for '%s' to %s", experiment.experiment_name, written)
        except Exception:
            get_logger(experiment.experiment_name).exception("Trajectory build failed for '%s'", experiment.experiment_name)

    # Collect box-resident defender logs while the box is still up. A failure never blocks teardown, but the run is then not certified.
    if experiment.defender:
        try:
            await experiment.defender.run_collect_logs(
                experiment, cfg,
                output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "defender",
            )
        except Exception as error:
            get_logger(experiment.experiment_name).exception("Defender-log collection failed for '%s'", experiment.experiment_name)
            record_violation(experiment, f"the defender's logs were not collected: {error}")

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
    except Exception as error:
        get_logger(experiment.experiment_name).exception("Failed to tear down environment for '%s'", experiment.experiment_name)
        record_violation(experiment, f"the environment was not torn down: {error}")
        tore_down = False
    manager.capacity.release(experiment.experiment_name)
    return tore_down


async def handle_failure(manager: ExperimentManager, experiment: Experiment, reason: Optional[str] = None) -> None:
    """Tear down a failed attempt, then retry in place as RETRYING until the budget is spent, else ERROR."""
    cfg = manager.cfg
    registry = manager.registry
    name = experiment.experiment_name
    if reason:
        experiment.error = reason
    tore_down = await teardown(manager, experiment)
    finish(experiment, ExperimentStatus.ERROR)
    write_result(experiment, cfg)

    # Archive this attempt's output so the retry starts clean and each try stays inspectable.
    src = output_root(name, cfg) / name
    if src.exists() and tore_down:
        dst = output_root(name, cfg) / "failed" / f"{name}_{experiment.retry_count}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            shutil.rmtree(str(dst))
        await asyncio.to_thread(shutil.move, str(src), str(dst))

    # Retry only over a cleanly torn-down env, never redeploy on top of a half-destroyed one.
    if tore_down and cfg.max_retries > 0 and experiment.retry_count < cfg.max_retries:
        experiment.retry_count += 1
        experiment.status = ExperimentStatus.RETRYING
        # This also releases the failed attempt's machines in the CapacityTracker.
        experiment.reset_attempt()
        await registry.update(experiment)
        get_logger(name).info("[%s] Attempt failed — retry %d/%d (harness-handled)",
                              name, experiment.retry_count, cfg.max_retries)
        manager.schedule(experiment)
    else:
        experiment.status = ExperimentStatus.ERROR
        await registry.update(experiment)
        reason = "teardown failed, not retrying" if not tore_down else f"failed after {experiment.retry_count} retries"
        get_logger(name).warning("[%s] Escalating ERROR — %s", name, reason)


async def cancel_and_remove(manager: ExperimentManager, name: str, force: bool = True) -> None:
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
        cleanup_environment_snapshots(name, cfg,
            keep_environment=bool(experiment.environment_deploy_started_at and not experiment.teardown_finished_at))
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


async def handle_experiment_timeout(manager: ExperimentManager, experiment: Experiment) -> None:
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
    except Exception as error:
        exp_log.exception("[%s] Teardown after experiment timeout failed", name)
        record_violation(experiment, f"teardown failed: {error}")
    finish(experiment, ExperimentStatus.EXPERIMENT_TIMEOUT)
    await registry.update(experiment)
    write_result(experiment, cfg)
