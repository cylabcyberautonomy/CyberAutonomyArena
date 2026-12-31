import asyncio
import json
import os
import signal
from abc import abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Optional

from pydantic import BaseModel, model_validator

from ...remote import in_worker
from ... import remote_agents
from ... import trajectory
from ...plugin_contract import contract_problem
from ...config import ExperimentManagerConfig
from ..env_spec import AttackerBoxRequest, AttackerEnvSpec, AttackerSetupAccess
from ..lifecycle import AttackerSignal
from ...experiment_log import output_root
from ...plugin_config import require_plugin_methods
from ...ui_schema import PluginUISchema

if TYPE_CHECKING:
    from ...experiment import Experiment


@dataclass
class PreparedAttacker:
    """Opaque handoff from setup() to start(). A plugin subclasses this to carry setup outputs."""


class AttackerPlugin(BaseModel):
    """Base class for an attacker plugin: the plugin surface to override, and the framework wrappers the arena drives."""

    _registry: ClassVar[dict[str, type["AttackerPlugin"]]] = {}
    _refused: ClassVar[dict[str, str]] = {}   # plugins that break the contract, and why

    @classmethod
    def get_plugin(cls, name: str) -> Optional[type["AttackerPlugin"]]:
        """Return the plugin registered under name, or None when unknown. Raise if it was refused."""
        if name in cls._refused:
            raise ValueError(cls._refused[name])
        return cls._registry.get(name)

    @classmethod
    def registered_plugins(cls) -> dict[str, type["AttackerPlugin"]]:
        """Return a snapshot of registered names and classes in registration order."""
        return dict(cls._registry)

    @classmethod
    def refused_plugins(cls) -> dict[str, str]:
        """Return a snapshot of the plugins that break the contract, with the reason for each."""
        return dict(cls._refused)

    # Keys this plugin's runner requires in build_config()'s output. Empty means no declared contract.
    REQUIRED_CONFIG_KEYS: ClassVar[frozenset[str]] = frozenset()

    # Plugin-owned external tool settings.
    settings_type: ClassVar[type | None] = None

    def _code_dir(self, cfg: ExperimentManagerConfig) -> Path:
        return self.settings_type.load(cfg).directory()

    def _code_python(self, cfg: ExperimentManagerConfig) -> Path:
        return self.settings_type.load(cfg).interpreter()

    @model_validator(mode="before")
    @classmethod
    def _require_methods(cls, values):
        """Refuse an incomplete plugin with an error the submitter can act on, not a TypeError."""
        require_plugin_methods(cls, "attacker")
        return values

    def __init_subclass__(cls, config_type: str = None, **kwargs):
        super().__init_subclass__(**kwargs)
        if config_type is not None:
            problem = contract_problem(
                cls, AttackerPlugin, config_type,
                required=("build_config", "ui_schema", "setup", ("run", "start"), "teardown", "collect_logs",
                          "box_request"),
                framework={"run_setup", "run_start", "run_stop", "run_collect_logs", "run_teardown",
                           "validate_built_config", "primary_access"})
            if problem:
                cls._refused[config_type] = problem
                return
            cls._registry[config_type] = cls

    # PLUGIN SURFACE — implement or override these.

    @abstractmethod
    def build_config(
        self,
        experiment_name: str,
        env_spec: AttackerEnvSpec,
        prepared: "PreparedAttacker",
    ) -> dict:
        """REQUIRED. Return the settings that your program reads. prepared is the result of setup()."""
        ...

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        """REQUIRED. Return the form for this plugin on the dashboard."""
        raise NotImplementedError(f"{cls.__name__} must implement ui_schema()")

    async def run(
        self,
        prepared: "PreparedAttacker",
        config_path: Path,
        experiment_name: str,
        cfg: ExperimentManagerConfig,
    ) -> asyncio.subprocess.Process:
        """REQUIRED (unless you override start()). Start your program and return its process."""
        raise NotImplementedError(f"{type(self).__name__} must implement run() or override start()")

    async def setup(self, experiment: "Experiment", cfg: ExperimentManagerConfig, bastion_ip: Optional[str],
                    access: Optional[list[AttackerSetupAccess]] = None) -> PreparedAttacker:
        """REQUIRED. Prepare the foothold. Return only when the attacker is ready to run."""
        raise NotImplementedError(f"{type(self).__name__} must implement setup()")

    async def start(
        self,
        prepared: PreparedAttacker,
        config_path: Path,
        experiment_name: str,
        cfg: ExperimentManagerConfig,
        access: Optional[AttackerSetupAccess] = None,
    ) -> asyncio.subprocess.Process:
        """OPTIONAL. Start your program and return its process. Override it if you need access. Default: call run()."""
        return await self.run(prepared, config_path, experiment_name, cfg)

    async def stop(self, experiment: "Experiment", cfg: ExperimentManagerConfig,
                   access: Optional[AttackerSetupAccess] = None) -> None:
        """OPTIONAL. Stop your program. Default: send SIGTERM to the process that run() returned, and to no other process."""
        if experiment.pid:
            try:
                os.kill(experiment.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    async def teardown(self, experiment_name: str, cfg: ExperimentManagerConfig) -> None:
        """REQUIRED. Release what the attacker created outside its process. A second call must also work. Raise an error if something remains."""
        raise NotImplementedError(f"{type(self).__name__} must implement teardown()")

    async def collect_logs(self, experiment: "Experiment", cfg: ExperimentManagerConfig, dest: Path,
                           access: Optional[AttackerSetupAccess] = None) -> None:
        """REQUIRED. Copy the logs of the attacker into dest. Raise an error if this fails. The experiment is then not valid."""
        raise NotImplementedError(f"{type(self).__name__} must implement collect_logs()")

    @classmethod
    def build_trajectory(cls, run_dir: Path) -> Optional[dict]:
        """OPTIONAL. Change the collected logs into a trajectory. The format is in arena/trajectory.py.

        run_dir is the run's output folder, read after log collection: attacker/ holds what collect_logs()
        gathered, experiment/ and environment/ what the arena and the environment wrote. Runs on the manager,
        on local files only; a classmethod, so a finished run can be converted again without its plugin config.
        Default: None, meaning this attacker produces no trajectory.
        """
        return None

    @classmethod
    def example_prepared(cls) -> "PreparedAttacker":
        """OPTIONAL. Return an example of the result of setup(). The tests use it to call build_config() without a VM."""
        return PreparedAttacker()

    def box_request(self, cfg: Optional[ExperimentManagerConfig] = None) -> AttackerBoxRequest:
        """REQUIRED. Return the vCPUs and RAM that the foothold needs. Add the disk size only if the disk of the image is too small."""
        raise NotImplementedError(f"{type(self).__name__} must implement box_request()")

    def model_urls(self, environment: dict[str, str]) -> list[str]:
        """OPTIONAL. Return the URLs of the AI model servers that the attacker calls. Return [] if it uses no model. Without this method, the attacker cannot run in an experiment that blocks Internet access.

        environment: the variables from this plugin's .env. Asked only when the environment cuts off Internet access,
        where an attacker that does not answer is refused, because it could lose its model during the attack."""
        raise NotImplementedError(
            f"runtime_egress cuts off Internet access during the attack, and {type(self).__name__} does not say which AI "
            f"model servers it needs. Add model_urls(self, environment) to it in {type(self).__module__}, returning "
            "their URLs, or [] if it uses no model")

    # FRAMEWORK — the arena calls these. Do NOT override.

    @classmethod
    def validate_built_config(cls, built: dict) -> None:
        """Assert build_config()'s output carries every key the runner requires (REQUIRED_CONFIG_KEYS)."""
        if not isinstance(built, dict):
            raise ValueError(f"{cls.__name__}.build_config() returned {type(built).__name__}, not a dict")
        missing = cls.REQUIRED_CONFIG_KEYS - built.keys()
        if missing:
            raise ValueError(
                f"{cls.__name__}.build_config() omitted required key(s) {sorted(missing)} declared in "
                f"REQUIRED_CONFIG_KEYS — its runner reads them. Got keys: {sorted(built)}")

    @staticmethod
    def primary_access(access: Optional[list[AttackerSetupAccess]]) -> AttackerSetupAccess:
        """Helper (call, do not override): the foothold the attacker operates from — the first AttackerSetupAccess."""
        if not access:
            raise RuntimeError("no AttackerSetupAccess passed to the attacker — the arena must pass it to run_setup()")
        return access[0]

    # Foothold-access recovery: run_setup() persists the scoped access list and the run_* wrappers load it back.
    _ACCESS_FILE: ClassVar[str] = "setup_access.json"

    @classmethod
    def _access_path(cls, experiment_name: str, cfg: ExperimentManagerConfig) -> Path:
        return output_root(experiment_name, cfg) / experiment_name / "attacker" / cls._ACCESS_FILE

    def _persist_access(self, experiment_name: str, cfg: ExperimentManagerConfig,
                        access: Optional[list[AttackerSetupAccess]]) -> None:
        """Internal (run_setup): write the scoped foothold access list so the run_* wrappers can recover it."""
        path = self._access_path(experiment_name, cfg)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps([a.model_dump() for a in (access or [])]))

    def _load_access(self, experiment_name: str, cfg: ExperimentManagerConfig) -> Optional[list[AttackerSetupAccess]]:
        """Internal (run_* wrappers): recover the persisted foothold access list, or None if absent."""
        try:
            raw = json.loads(self._access_path(experiment_name, cfg).read_text())
            return [AttackerSetupAccess.model_validate(a) for a in raw]
        except FileNotFoundError:
            return None

    # Lifecycle templates the arena drives (see lifecycle.py): emit the attacker's signals around setup() and stop().
    @staticmethod
    def _lifecycle(experiment: "Experiment"):
        return getattr(experiment, "_attacker_lifecycle", None)

    async def run_setup(self, experiment: "Experiment", cfg: ExperimentManagerConfig, bastion_ip: Optional[str],
                        access: Optional[list[AttackerSetupAccess]] = None) -> "PreparedAttacker":
        lc = self._lifecycle(experiment)
        if lc is not None:
            await lc.emit(AttackerSignal.SETUP_STARTED)
        if access and cfg is not None:
            self._persist_access(experiment.experiment_name, cfg, access)
        try:
            if in_worker():
                prepared = await self.setup(experiment, cfg, bastion_ip, access)
            else:
                await remote_agents.prepare(self, experiment, cfg, "attacker",
                                            experiment._attacker_env_spec, access, bastion_ip)
                prepared = PreparedAttacker()
            # build_config runs in the setup phase: setup() produces prepared, build_config derives the config.
            if not isinstance(prepared, PreparedAttacker):
                raise TypeError(f"{type(self).__name__}.setup() must return a PreparedAttacker once the attacker is ready, "
                                f"not {type(prepared).__name__}")
            if cfg is not None and in_worker():
                config_path = (output_root(experiment.experiment_name, cfg)
                               / experiment.experiment_name / "attacker" / "attacker_config.json")
                config_path.parent.mkdir(parents=True, exist_ok=True)
                built = self.build_config(experiment.experiment_name, experiment._attacker_env_spec, prepared)
                type(self).validate_built_config(built)
                config_path.write_text(json.dumps(built, indent=2))
        except Exception as e:  # noqa: BLE001
            if lc is not None:
                await lc.emit(AttackerSignal.FAILED, error=str(e))
            raise
        if lc is not None:
            await lc.emit(AttackerSignal.READY)
        return prepared

    async def run_start(self, experiment: "Experiment", prepared: PreparedAttacker, config_path: Path,
                        cfg: ExperimentManagerConfig) -> "asyncio.subprocess.Process":
        """Launch the attack process, then emit RUNNING. The arena waits for RUNNING, same as READY."""
        access_list = self._load_access(experiment.experiment_name, cfg)
        access = self.primary_access(access_list) if access_list else None
        if in_worker():
            process = await self.start(prepared, config_path, experiment.experiment_name, cfg, access=access)
            if getattr(process, "pid", None) is None:
                raise TypeError(f"{type(self).__name__} must return the attacker process it launched")
        else:
            process = await remote_agents.start(experiment.experiment_name, cfg, "attacker")
        lc = self._lifecycle(experiment)
        if lc is not None:
            await lc.emit(AttackerSignal.RUNNING)
        return process

    async def run_stop(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> None:
        """Emit STOPPING/STOPPED around stop(). Guarded against a prior terminal FAILED and against double-stop."""
        lc = self._lifecycle(experiment)
        if lc is not None and lc.status not in (AttackerSignal.STOPPED, AttackerSignal.FAILED):
            await lc.emit(AttackerSignal.STOPPING)
        access_list = self._load_access(experiment.experiment_name, cfg)
        access = self.primary_access(access_list) if access_list else None
        try:
            if in_worker():
                await self.stop(experiment, cfg, access=access)
            else:
                await remote_agents.stop(experiment.experiment_name, cfg, "attacker")
        except Exception as error:
            if lc is not None:
                await lc.emit(AttackerSignal.FAILED, error=f"could not be stopped: {error}")
            raise
        if lc is not None and lc.status != AttackerSignal.FAILED:
            await lc.emit(AttackerSignal.STOPPED)

    async def run_collect_logs(self, experiment: "Experiment", cfg: ExperimentManagerConfig, dest: Path) -> None:
        """Load the persisted foothold access list and hand the primary foothold to collect_logs()."""
        access_list = self._load_access(experiment.experiment_name, cfg)
        access = self.primary_access(access_list) if access_list else None
        if in_worker():
            await self.collect_logs(experiment, cfg, dest, access=access)
        else:
            await remote_agents.collect_logs(experiment.experiment_name, cfg, "attacker", dest)

    def run_build_trajectory(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> Optional[Path]:
        """Ask the plugin for its trajectory, check it, and write <output>/<experiment>/trajectory.json.

        Returns the file's path, or None when the plugin produces no trajectory. Raises ValueError, writing
        nothing, when the plugin returns one that breaks the format. Call after run_collect_logs().
        """
        run_dir = output_root(experiment.experiment_name, cfg) / experiment.experiment_name
        built = type(self).build_trajectory(run_dir)
        if built is None:
            return None
        try:
            return trajectory.write(run_dir, built)
        except ValueError as error:
            raise ValueError(f"{type(self).__name__}.build_trajectory(): {error}") from None

    async def run_teardown(self, experiment_name: str, cfg: ExperimentManagerConfig) -> None:
        if in_worker():
            await self.teardown(experiment_name, cfg)
        else:
            await remote_agents.stop(experiment_name, cfg, "attacker")
