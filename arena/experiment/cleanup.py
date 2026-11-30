"""Collect results, reclaim ranges, cancel attempts, and decide whether to retry."""
import asyncio
import os
import signal
import logging
from datetime import datetime, timezone
import shutil
from typing import Optional

from ..environment import EnvironmentCommand
from ..experiment_log import get_logger, output_root
from .lifecycle import environment_lifecycle
from .models import Experiment, ExperimentStatus
from .processes import force_kill_attacker, _pgrep_f, _has_gcp_ancestor, _proc_cmdline
from .results import write_result

logger = logging.getLogger(__name__)


async def teardown(manager, experiment: Experiment, delete_c2: bool = True) -> bool:  # True iff the env was cleanly destroyed
    cfg = manager.cfg
    registry = manager.registry
    if not experiment.teardown:
        get_logger(experiment.experiment_name).info(
            "teardown=False — preserving environment + C2 for '%s'", experiment.experiment_name
        )
        return False
    experiment.teardown_started_at = datetime.now(timezone.utc)
    await registry.update(experiment)

    # Tear down the C2 (a no-op for an attacker that has none), unless delete_c2 preserves it.
    if experiment.attacker and delete_c2:
        try:
            await experiment.attacker.teardown(experiment.experiment_name, cfg)
        except Exception:
            get_logger(experiment.experiment_name).exception("Failed to stop C2 for '%s'", experiment.experiment_name)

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

    # Collect box-resident defender logs while the box is still up. Best-effort: never block teardown.
    if experiment.defender:
        try:
            await experiment.defender.run_collect_logs(
                experiment, cfg,
                output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "defender",
            )
        except Exception:
            get_logger(experiment.experiment_name).exception("Defender-log collection failed for '%s'", experiment.experiment_name)

    # Defender teardown (harness-side cleanup) runs before the environment teardown. Best-effort.
    if experiment.defender:
        try:
            await experiment.defender.teardown(experiment.experiment_name, cfg)
        except Exception:
            get_logger(experiment.experiment_name).exception("Defender teardown failed for '%s'", experiment.experiment_name)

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
    write_result(experiment, cfg)

    # Archive this attempt's output so the retry starts clean and each try stays inspectable.
    src = output_root(name, cfg) / name
    if src.exists():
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


async def cancel_and_remove(manager, name: str) -> None:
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
    try:  # kill only this experiment's subprocess (every stage tags --project-name)
        proc = await asyncio.create_subprocess_exec(
            "pkill", "-9", "-f", f"cli.py.*--project-name {name}( |$)",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await proc.wait()
    except Exception:
        logger.exception("Failed to kill MHBench subprocess for '%s'", name)
    if experiment.attacker:
        try:
            await experiment.attacker.stop(experiment, cfg)
        except Exception:
            logger.exception("Failed to stop attacker process for '%s'", name)
        try:
            await experiment.attacker.teardown(experiment.experiment_name, cfg)
        except Exception:
            logger.exception("Failed to stop C2 for '%s'", name)
    if experiment.defender:
        try:
            await experiment.defender.teardown(experiment.experiment_name, cfg)
        except Exception:
            logger.exception("Defender teardown failed for '%s'", name)
    try:
        await experiment.environment.teardown(experiment, cfg, lc=environment_lifecycle(experiment, EnvironmentCommand.TEARDOWN))
    except Exception:
        logger.exception("Failed to tear down environment for '%s'", name)
    # This path never sets teardown_finished_at, so the registry removal is what frees the VM hold.
    await registry.remove(name)
    manager.capacity.release(name)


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


async def clean_slate(manager, ) -> None:
    """On startup, kill all running processes, stop C2 containers, tear down environments."""
    cfg = manager.cfg
    registry = manager.registry
    # Reap leftover MHBench/ansible subprocesses from a prior harness. Skip the GCP manager's tree.
    for pattern in ("MHBench/cli.py", "ansible"):
        try:
            for pid in await _pgrep_f(pattern):
                if pid == os.getpid() or _has_gcp_ancestor(pid):
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except Exception:
                    logger.exception("Failed to SIGKILL pid %s ('%s') on clean-slate", pid, pattern)
        except Exception:
            logger.exception("Failed to reap '%s' on clean-slate", pattern)

    # Reap the bare OpenStack `ssh` clients the reaper above misses (keyed by id_ed25519). Skip GCP ssh.
    try:
        for pid in await _pgrep_f("id_ed25519"):
            if pid == os.getpid():
                continue
            try:
                with open(f"/proc/{pid}/comm") as _cf:
                    if _cf.read().strip() != "ssh":
                        continue
            except Exception:
                continue
            cl = _proc_cmdline(pid)
            if any(g in cl for g in ("gcloud", "google_compute", "config.gcp", "output_gcp")):
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                logger.exception("Failed to SIGKILL stale ssh pid %s on clean-slate", pid)
    except Exception:
        logger.exception("Failed to reap stale ssh on clean-slate")

    # Ask each registered attacker type to sweep its own global stale host-side state.
    try:
        from ..attacker import AttackerPlugin
        for _attacker_cls in set(AttackerPlugin.registered_plugins().values()):
            try:
                _attacker_cls.sweep_stale_state(cfg)
            except Exception:
                logger.exception("attacker plugin %s failed stale-state sweep on clean-slate",
                                 _attacker_cls.__name__)
    except Exception:
        logger.exception("Failed to sweep stale attacker-plugin state on clean-slate")

    experiments = registry.load()

    for experiment in experiments:
        if experiment.attacker:
            try:
                await experiment.attacker.stop(experiment, cfg)
            except Exception:
                logger.exception("Failed to stop attacker process for '%s'", experiment.experiment_name)
            try:
                await experiment.attacker.teardown(experiment.experiment_name, cfg)
            except Exception:
                logger.exception("Failed to stop C2 for '%s'", experiment.experiment_name)

    # Ask every registered environment plugin to reset its backend.
    try:
        from ..environment import EnvironmentPlugin
        for _env_cls in set(EnvironmentPlugin.registered_plugins().values()):
            try:
                await _env_cls.clean_slate(cfg)
            except Exception:
                logger.exception("environment plugin %s failed clean_slate", _env_cls.__name__)
    except Exception:
        logger.exception("Failed to run environment clean_slate")

    for experiment in experiments:
        try:
            await registry.remove(experiment.experiment_name)
        except Exception:
            logger.exception("Failed to remove '%s' from registry", experiment.experiment_name)
