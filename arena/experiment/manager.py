"""Own application state and coordinate submission, scheduling, and shutdown."""
import asyncio
from datetime import datetime, timezone
import logging
import shutil

from ..config import ExperimentManagerConfig
from ..environment.capacity import CapacityTracker
from ..experiment_log import output_root, register_output_root
from .cleanup import cancel_and_remove, clean_slate
from .errors import ExperimentConflict, ExperimentNotFound, InvalidExperiment, OutputArchiveError
from .gates import PriorityLock
from .models import Experiment, ExperimentSpecs, ExperimentStatus
from .registry import Registry
from .scheduling import run_experiment_gated

logger = logging.getLogger(__name__)


class ExperimentManager:
    """One application's configuration, registry, tasks, and concurrency gates."""

    def __init__(self, cfg: ExperimentManagerConfig, registry: Registry | None = None):
        self.cfg = cfg
        self.registry = registry if registry is not None else Registry(cfg.registry_path)
        self.tasks: dict[str, asyncio.Task] = {}
        self.provision_gate = PriorityLock(cfg.max_concurrent_openstack_ops)
        self.configure_gate = PriorityLock(cfg.max_concurrent_configures)
        self.collect_gate = asyncio.Semaphore(cfg.max_concurrent_collects)
        self.attacker_setup_gate = PriorityLock(cfg.max_concurrent_attacker_setups)
        self.deploy_buffer = asyncio.Semaphore(cfg.max_deployed)
        self.inflight_gate = PriorityLock(cfg.max_active_experiments)
        self.capacity = CapacityTracker(max_active_vms=cfg.max_active_vms,
                                        active_source=self.registry.load,
                                        max_active_cpus=cfg.max_active_cpus)

    async def start(self) -> None:
        """Prepare the orchestration worker and reclaim tracked stale ranges."""
        if self.cfg.orchestration is None:
            raise ValueError("Configure orchestration.host for the environment provisioning VM")
        from ..remote import ensure_worker
        from ..secret_environment import environment_files
        await asyncio.to_thread(ensure_worker, self.cfg.orchestration, True, environment_files(self.cfg))
        await self.clean_slate()

    async def clean_slate(self) -> None:
        await clean_slate(self)

    async def close(self) -> None:
        try:
            await self.clean_slate()
        except Exception:
            logger.exception("Clean-slate on shutdown failed")
        logging.shutdown()

    def schedule(self, experiment: Experiment) -> None:
        self.tasks[experiment.experiment_name] = asyncio.create_task(run_experiment_gated(self, experiment))

    async def cancel(self, name: str) -> None:
        await cancel_and_remove(self, name)

    def list(self) -> list[Experiment]:
        return self.registry.load()

    def get(self, name: str) -> Experiment:
        try:
            return self.registry.get(name)
        except KeyError as error:
            raise ExperimentNotFound("Experiment not found") from error

    async def set_priority(self, name: str, priority: int) -> bool:
        try:
            experiment = self.registry.get(name)
        except KeyError as error:
            raise ExperimentNotFound(f"'{name}' not found") from error
        experiment.priority = priority
        await self.registry.update(experiment)
        return await self.capacity.reprioritize(name, priority)

    async def submit(self, data: ExperimentSpecs) -> Experiment:
        """Preserve prior output, register a validated submission, and enqueue it."""
        cfg = self.cfg
        from ..remote_agents import validate_installation, snapshot_environment, cleanup_environment_snapshots
        environments = {}
        try:
            for role, plugin in (("attacker", data.attacker), ("defender", data.defender)):
                if plugin is not None:
                    settings = validate_installation(plugin, cfg)
                    environments[role] = (settings, settings.resolved_environment())
        except ValueError as error:
            raise InvalidExperiment(str(error)) from error
        now = datetime.now(timezone.utc)
        name = data.experiment_name
        register_output_root(name, data.output_dir)
        registered = any(e.experiment_name == name for e in self.registry.load())
        exp_out = output_root(name, cfg) / name
        if (registered or exp_out.exists()) and not data.overwrite:
            raise ExperimentConflict(
                f"'{name}' already exists; pass overwrite=true to cancel+replace it, or use a different name")
        if registered:
            await self.cancel(name)
        if exp_out.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
            archive = output_root(name, cfg) / "replaced" / f"{name}_{stamp}"
            archive.parent.mkdir(parents=True, exist_ok=True)
            try:
                await asyncio.to_thread(shutil.move, str(exp_out), str(archive))
                logger.info("Archived prior output of '%s' to %s before overwrite", name, archive)
            except Exception as error:
                logger.exception("Failed to archive prior output of '%s' — aborting overwrite to avoid data loss", name)
                raise OutputArchiveError(
                    f"Could not archive existing output for '{name}'; overwrite aborted to avoid destroying prior results"
                ) from error
        experiment = Experiment(
            experiment_name=name, status=ExperimentStatus.QUEUED, environment=data.environment,
            attacker=data.attacker, defender=data.defender, trial=data.trial, teardown=data.teardown,
            created_at=now, updated_at=now, priority=max(0, min(1000, int(data.priority))),
        )
        experiment.attacker_plugin = data.attacker_plugin
        experiment.attacker_spec = data.attacker_spec
        experiment.metadata["experiment"]["output_dir"] = str(output_root(name, cfg).resolve())
        experiment.attacker_config = data.attacker_config
        experiment.defender_config = data.defender_config
        try:
            await self.registry.add(experiment)
            try:
                for role, (settings, values) in environments.items():
                    snapshot_environment(name, cfg, role, settings, values)
            except BaseException:
                cleanup_environment_snapshots(name, cfg)
                await self.registry.remove(name)
                raise
        except ValueError as error:
            raise ExperimentConflict(str(error)) from error
        self.schedule(experiment)
        return experiment
