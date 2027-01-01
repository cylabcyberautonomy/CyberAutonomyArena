"""Own application state and coordinate submission, scheduling, and shutdown."""
import asyncio
from datetime import datetime, timezone
import logging
from pathlib import Path
import shutil
from weakref import WeakValueDictionary

from ..config import ExperimentManagerConfig
from ..environment.capacity import CapacityTracker
from ..experiment_log import output_root, register_output_root
from .cleanup import cancel_and_remove
from .errors import ExperimentConflict, ExperimentNotFound, InvalidExperiment, OutputArchiveError, ManagerTeardownError
from .gates import PriorityLock
from .leases import Leases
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
        self.leases = Leases(self)
        self._deletions = WeakValueDictionary()
        self._submission_lock = asyncio.Lock()
        self._accepting_experiments = True
        self._teardown_task = None
        self._manager_state = "running"
        self._teardown_error = None
        self._idle = None
        self._created_vm = False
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
        """Prepare the orchestration worker and reclaim experiments from the last run."""
        if self.cfg.orchestration is None:
            raise ValueError("Configure orchestration.host for the environment provisioning VM")
        new_vm = False
        if self.cfg.orchestration.host is None:
            from ..orchestration import create_orchestration_vm, saved_orchestration_vm, saved_vm_directory
            directory = saved_vm_directory(self.cfg.registry_path)
            saved = await asyncio.to_thread(saved_orchestration_vm, self.cfg.orchestration, directory)
            if saved is None:
                self.cfg.orchestration = await asyncio.to_thread(create_orchestration_vm, self.cfg.orchestration, directory)
                new_vm = True
                logger.warning("Created orchestration VM %s at %s", self.cfg.orchestration.vm.name, self.cfg.orchestration.host)
            else:
                self.cfg.orchestration = saved
                logger.warning("Reusing orchestration VM %s at %s", saved.vm.name, saved.host)
            self._created_vm = True
        from ..remote import ensure_worker
        from ..secret_environment import environment_files
        from ..orchestration import delete_orchestration_vm, delete_when_idle, forget_orchestration_vm, saved_vm_directory
        try:
            root = await asyncio.to_thread(ensure_worker, self.cfg.orchestration, True, environment_files(self.cfg))
            self._idle = await asyncio.to_thread(delete_when_idle, self.cfg.orchestration, root)
        except BaseException:
            if new_vm:
                await asyncio.to_thread(delete_orchestration_vm, self.cfg.orchestration.vm)
                forget_orchestration_vm(saved_vm_directory(self.cfg.registry_path))
            raise
        if self._idle and self._idle["problem"]:
            logger.warning("When the orchestration VM is idle it will %s. %s",
                           {"power off": "power off instead of being deleted", "nothing": "keep running"}[self._idle["when_idle"]],
                           self._idle["problem"])
        # Cloud SDKs and credentials belong on the orchestration VM. Admission uses the
        # configured VM/CPU caps rather than querying local OpenStack tooling.
        await self.clean_slate()
        await self.leases.resume()

    async def clean_slate(self) -> None:
        """Reclaim tracked experiments while honoring explicitly preserved ranges."""
        for experiment in self.registry.load():
            await self.cancel(experiment.experiment_name, force=experiment.teardown)

    async def close(self) -> None:
        await self.leases.close()
        try:
            if self._teardown_task is not None:
                try:
                    await asyncio.shield(self._teardown_task)
                except Exception:
                    logger.exception("Explicit manager teardown did not complete")
            elif self._created_vm:
                try:
                    await self.teardown_manager()
                except Exception:
                    logger.exception("Could not tear down the orchestration VM Arena created")
            else:
                try:
                    await self.clean_slate()
                except Exception:
                    logger.exception("Clean-slate on shutdown failed")
        finally:
            logging.shutdown()

    def schedule(self, experiment: Experiment) -> None:
        if not self._accepting_experiments:
            return
        self.tasks[experiment.experiment_name] = asyncio.create_task(run_experiment_gated(self, experiment))

    async def cancel(self, name: str, force: bool = True, only: Experiment | None = None) -> bool:
        """Stop and remove an experiment. With only, do nothing and return False unless the name still belongs to it."""
        # One at a time per name: a client and an ended lease may both delete it, and must not tear it down twice.
        async with self._deletions.setdefault(name, asyncio.Lock()):
            if only is not None and not any(item is only for item in self.registry.load()):
                return False
            await cancel_and_remove(self, name, force=force)
            return True

    def list(self) -> list[Experiment]:
        return self.registry.load()

    def get(self, name: str) -> Experiment:
        try:
            return self.registry.get(name)
        except KeyError as error:
            raise ExperimentNotFound(self.leases.ended.get(name, "Experiment not found")) from error

    async def set_priority(self, name: str, priority: int) -> bool:
        """Change an experiment's priority. Return True if it was waiting in a queue ordered by priority."""
        try:
            experiment = self.registry.get(name)
        except KeyError as error:
            raise ExperimentNotFound(f"'{name}' not found") from error
        # The gates read the priority from the experiment, so setting it reorders every one of them.
        experiment.priority = priority
        waiting = any(gate.is_waiting(experiment) for gate in vars(self).values() if isinstance(gate, PriorityLock))
        await self.registry.update(experiment)
        return await self.capacity.reprioritize(name, priority) or waiting

    async def submit(self, data: ExperimentSpecs, *, submitted_by: str | None = None) -> Experiment:
        """Validate installation, preserve prior output, snapshot settings, and enqueue.

        The API requires submitted_by; it is None only for callers inside the process.
        """
        async with self._submission_lock:
            self._require_accepting_experiments()
            return await self._submit(data, submitted_by)

    def _require_accepting_experiments(self):
        if not self._accepting_experiments:
            raise ExperimentConflict("This experiment manager is being torn down or has been torn down")

    def manager_status(self):
        vm = self.cfg.orchestration.vm if self.cfg.orchestration else None
        return {"status": self._manager_state, "accepting_experiments": self._accepting_experiments,
                "orchestration_vm": vm.model_dump(mode="json") if vm else None,
                "orchestration_vm_idle": self._idle,
                "error": self._teardown_error}

    async def teardown_manager(self):
        """Drain experiments before deleting the explicitly configured orchestration VM."""
        async with self._submission_lock:
            vm = self.cfg.orchestration.vm if self.cfg.orchestration else None
            if vm is None:
                raise InvalidExperiment("Configure orchestration.vm with the cloud identity of this manager's VM before manager teardown")
            if self._manager_state == "torn_down":
                return self.manager_status()
            if self._teardown_task is None or self._teardown_task.done():
                self._accepting_experiments = False
                self._manager_state = "tearing_down"
                self._teardown_error = None
                self._teardown_task = asyncio.create_task(self._teardown_manager(vm))
            task = self._teardown_task
        # A disconnected HTTP caller must not interrupt cleanup or VM deletion.
        await asyncio.shield(task)
        return self.manager_status()

    async def _teardown_manager(self, vm):
        try:
            failures = []
            for experiment in list(self.registry.load()):
                try:
                    await self.cancel(experiment.experiment_name, force=True)
                except Exception:
                    logger.exception("Could not clean experiment %s during manager teardown", experiment.experiment_name)
                    failures.append(experiment.experiment_name)
            if failures or self.registry.load():
                raise RuntimeError("Experiment cleanup is incomplete; the orchestration VM was retained. Retry manager teardown after resolving cleanup failures")
            from ..orchestration import delete_orchestration_vm, forget_orchestration_vm, saved_vm_directory
            await asyncio.to_thread(delete_orchestration_vm, vm)
            if self._created_vm:
                forget_orchestration_vm(saved_vm_directory(self.cfg.registry_path))
            self._manager_state = "torn_down"
        except Exception as error:
            self._manager_state = "teardown_failed"
            self._teardown_error = str(error)
            raise ManagerTeardownError(str(error)) from error

    def _prepare_submission(self, data):
        """Capture effective inputs once so queueing never re-reads mutable source files."""
        environments = {}
        try:
            from ..composition import HydraSubmission, compose_experiment
            if isinstance(data, HydraSubmission):
                data = compose_experiment(data, self.cfg).specs
            for role, settings in data.resolve_plugins(self.cfg).items():
                values = (data._composed_environments[role] if role in data._composed_environments
                          else settings.resolved_environment())
                environments[role] = (settings, values, settings.resolved_files())
        except ValueError as error:
            raise InvalidExperiment(str(error)) from error
        return data, environments

    def _queued_experiment(self, data, submitted_by=None):
        now = datetime.now(timezone.utc)
        name = data.experiment_name
        register_output_root(name, data.output_dir)
        experiment = Experiment(
            experiment_name=name, status=ExperimentStatus.QUEUED, environment=data.environment,
            attacker=data.attacker, defender=data.defender, trial=data.trial, teardown=data.teardown,
            created_at=now, updated_at=now, priority=max(0, min(1000, int(data.priority))),
        )
        experiment.submitted_by = submitted_by
        experiment.attacker_plugin = data.attacker_plugin
        experiment.attacker_spec = data.attacker_spec
        experiment.metadata["experiment"]["output_dir"] = str(output_root(name, self.cfg).resolve())
        experiment.metadata["experiment"]["composition"] = data._composition_source or None
        experiment.attacker_config = data.attacker_config
        experiment.defender_config = data.defender_config
        experiment.lease_seconds = data.lease_seconds
        self.leases.extend(experiment)
        return experiment

    async def submit_batch(self, data, *, submitted_by: str | None = None):
        """Validate a whole batch, capture all private inputs, then enqueue in list order."""
        from ..composition import compose_batch
        from ..remote_agents import snapshot_environment, cleanup_environment_snapshots
        async with self._submission_lock:
            self._require_accepting_experiments()
            try:
                results = await asyncio.to_thread(compose_batch, data, self.cfg)
            except ValueError as error:
                raise InvalidExperiment(str(error)) from error
            prepared = [self._prepare_submission(result.specs) for result in results]
            registered = {experiment.experiment_name for experiment in self.registry.load()}
            for specs, _ in prepared:
                root = Path(specs.output_dir) if specs.output_dir else output_root(specs.experiment_name, self.cfg)
                if specs.experiment_name in registered or (root / specs.experiment_name).exists():
                    raise ExperimentConflict(f"'{specs.experiment_name}' already exists; batch experiments require unused names")
            experiments = [self._queued_experiment(specs, submitted_by) for specs, _ in prepared]
            try:
                for experiment, (_, environments) in zip(experiments, prepared):
                    for role, (settings, values, files) in environments.items():
                        snapshot_environment(experiment.experiment_name, self.cfg, role, settings, values)
                try:
                    await self.registry.add_many(experiments)
                except ValueError as error:
                    raise ExperimentConflict(str(error)) from error
            except BaseException:
                for experiment in experiments:
                    cleanup_environment_snapshots(experiment.experiment_name, self.cfg)
                raise
            # No await between schedules: every accepted member is registered and snapshotted first.
            for experiment in experiments:
                self.schedule(experiment)
                self.leases.watch(experiment)
            return experiments

    async def _submit(self, data, submitted_by=None):
        from ..remote_agents import snapshot_environment, cleanup_environment_snapshots
        cfg = self.cfg
        data, environments = self._prepare_submission(data)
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
        experiment = self._queued_experiment(data, submitted_by)
        try:
            await self.registry.add(experiment)
            try:
                for role, (settings, values, files) in environments.items():
                    snapshot_environment(name, cfg, role, settings, values)
            except BaseException:
                cleanup_environment_snapshots(name, cfg)
                await self.registry.remove(name)
                raise
        except ValueError as error:
            raise ExperimentConflict(str(error)) from error
        self.schedule(experiment)
        self.leases.watch(experiment)
        return experiment
