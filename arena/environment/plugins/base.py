"""Base class for the environment plugin, one of the selectable systems (environment / attacker / defender)."""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Optional

from pydantic import BaseModel

from ...config import ExperimentManagerConfig
from ...plugin_contract import contract_problem
from ...ui_schema import PluginUISchema
from ..environment import DeployedEnvironment, ObjectiveVerdict
from ..lifecycle import EnvironmentLifecycle

if TYPE_CHECKING:
    from ...experiment import Experiment


def _requested_box(plugin, request_type, cfg):
    """What the plugin's box_request() returns, once it is known to be a size."""
    if plugin is None:
        return None
    request = plugin.box_request(cfg)
    if not isinstance(request, request_type):
        fields = ", ".join(name for name, field in request_type.model_fields.items() if field.is_required())
        raise TypeError(f"{type(plugin).__name__}.box_request() must return an instance of {request_type.__name__} "
                        f"(required: {fields}), not {type(request).__name__}")
    return request


class EnvironmentPlugin(BaseModel):
    """Base for environment deployers. Subclass with ``config_type="..."`` to register a selectable plugin."""

    _registry: ClassVar[dict[str, type["EnvironmentPlugin"]]] = {}
    _refused: ClassVar[dict[str, str]] = {}   # plugins that break the contract, and why
    settings_type: ClassVar[type | None] = None

    @classmethod
    def get_plugin(cls, name: str) -> Optional[type["EnvironmentPlugin"]]:
        """Return the plugin registered under name, or None when unknown. Raise if it was refused."""
        if name in cls._refused:
            raise ValueError(cls._refused[name])
        return cls._registry.get(name)

    @classmethod
    def registered_plugins(cls) -> dict[str, type["EnvironmentPlugin"]]:
        """Return a snapshot of registered names and classes in registration order."""
        return dict(cls._registry)

    @classmethod
    def refused_plugins(cls) -> dict[str, str]:
        """Return a snapshot of the plugins that break the contract, with the reason for each."""
        return dict(cls._refused)

    def __init_subclass__(cls, config_type: str = None, **kwargs):
        super().__init_subclass__(**kwargs)
        if config_type is not None:
            problem = contract_problem(
                cls, EnvironmentPlugin, config_type,
                required=("ui_schema", "resolve_spec", "list_specs", "capacity", "provision", "configure", "collect",
                          "teardown", "leftovers", "attacker_spec", "attacker_setup_access", "attacker_credential",
                          "defender_spec", "defender_setup_access", "defender_credential", "defender_box",
                          "program_ingress",
                          *(["attacker_destinations"] if cls.seal is not EnvironmentPlugin.seal else [])),
                framework={"handle_env_request"})
            if problem:
                cls._refused[config_type] = problem
                return
            EnvironmentPlugin._registry[config_type] = cls

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        """The dashboard form for this plugin."""
        raise NotImplementedError(f"{cls.__name__} must implement ui_schema()")

    # -- what to deploy ----------------------------------------------------
    def resolve_spec(self, cfg: ExperimentManagerConfig) -> str:
        """The resolved, canonical identifier of the environment to deploy."""
        raise NotImplementedError(f"{type(self).__name__} must implement resolve_spec()")

    def list_specs(self, cfg: ExperimentManagerConfig) -> list[str]:
        """Topology identifiers available on the orchestration VM."""
        raise NotImplementedError(f"{type(self).__name__} must implement list_specs()")

    # -- lifecycle ---------------------------------------------------------
    async def capacity(
        self, experiment: "Experiment", cfg: ExperimentManagerConfig
    ) -> list[tuple[int, int, int]]:
        """(vcpus, ram_mb, disk_gb) for each VM in the topology, including the management host, for admission."""
        raise NotImplementedError(f"{type(self).__name__} must implement capacity()")

    async def provision(
        self, experiment: "Experiment", c2c_url: Optional[str], cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> tuple[DeployedEnvironment, Optional[str]]:
        """Emits DEPLOYING -> DEPLOYED (or FAILED) on `lc`."""
        raise NotImplementedError(f"{type(self).__name__} must implement provision()")

    async def configure(
        self,
        experiment: "Experiment",
        bastion_ip: Optional[str],
        c2c_url: Optional[str],
        cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> None:
        """Emits CONFIGURING -> CONFIGURED (or FAILED) on `lc`. Any post-configure step is internal to the plugin."""
        raise NotImplementedError(f"{type(self).__name__} must implement configure()")

    async def collect(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> None:
        """Pull every host's logs into the experiment's output tree before teardown. Raise if a host's logs are missing."""
        raise NotImplementedError(f"{type(self).__name__} must implement collect()")

    def judge_objective(self, experiment: "Experiment", collected: Path) -> Optional[ObjectiveVerdict]:
        """OPTIONAL. Decide from the files collect() put in `collected` whether the attacker met its objective.

        Return None when they do not settle it: the result then says "unknown". Never treat missing evidence as a failed
        attack. Runs on the manager, after collect() succeeded. The attacker's and the defender's own claims are not here."""
        return None

    async def seal(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> None:
        """Apply runtime isolation after setup and before attacker execution; failure aborts the run."""
        return None

    def attacker_destinations(self, cfg: ExperimentManagerConfig) -> Optional[list[dict]]:
        """What seal() lets the attacker reach outside the range, as {"cidr", "ports"} entries. None: no restriction.

        Required with seal(). The arena checks an AI attacker's model servers against it before anything is built."""
        return None

    @classmethod
    async def clean_slate(cls, cfg: ExperimentManagerConfig) -> None:
        """Reset this backend's global state at manager startup. Default: no-op. Must be best-effort."""
        return None

    async def teardown(
        self, experiment: "Experiment", cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> None:
        """Reclaim everything this environment created for the experiment, then emit TEARING_DOWN -> TORN_DOWN (or FAILED).

        The contract covers hosts added via add_host during the run (decoys, restored VMs), not just the
        initial topology. An environment that implements add_host MUST track what it created and reap it here."""
        raise NotImplementedError(f"{type(self).__name__} must implement teardown()")

    async def leftovers(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> list[str]:
        """Ask the cloud what still exists for the experiment after teardown(). Empty means everything is gone.

        Read the cloud's own list, not teardown()'s outcome. Raise if the cloud cannot be asked."""
        raise NotImplementedError(f"{type(self).__name__} must implement leftovers()")

    # -- spec production (the env produces the agent-facing specs + setup access) ------
    def attacker_spec(self, deployed, cfg: ExperimentManagerConfig):
        """AGENT-FACING AttackerEnvSpec: objective + foothold identity (no creds/routing)."""
        raise NotImplementedError(f"{type(self).__name__} must implement attacker_spec()")

    def attacker_setup_access(self, deployed, bastion_ip, cfg: ExperimentManagerConfig):
        """SETUP ACCESS: list[SetupAccess] for the attacker's foothold(s) (setup-time key + routing)."""
        raise NotImplementedError(f"{type(self).__name__} must implement attacker_setup_access()")

    def defender_spec(self, deployed, cfg: ExperimentManagerConfig):
        """AGENT-FACING DefenderEnvSpec: objective + host inventory (no creds/routing)."""
        raise NotImplementedError(f"{type(self).__name__} must implement defender_spec()")

    def defender_setup_access(self, deployed, bastion_ip, cfg: ExperimentManagerConfig):
        """SETUP ACCESS: list[SetupAccess] for the victims (+ the defender box) the defender may reach."""
        raise NotImplementedError(f"{type(self).__name__} must implement defender_setup_access()")

    def host_inventory(self, deployed, cfg: ExperimentManagerConfig) -> Optional[dict]:
        """OPTIONAL. The deployed hosts by network, recorded in the run folder for trajectories (format: arena/trajectory.py).

        {"environment": <name>, "networks": [{"id": <network>, "cidr": <cidr>, "attacker": <true on the
        attacker's own network>, "hosts": [{"id": <ip>, "name": <host name>}, ...]}, ...]}. No credentials or
        routing. Default: None, meaning this environment records no hosts and its runs get no trajectory.
        """
        return None

    # -- per-system credential issuance (the environment's job) ----------------------------------
    # The environment issues separate per-system credentials, each scoped to that system's own boxes.
    def attacker_credential(self, deployed, cfg: ExperimentManagerConfig) -> str:
        """The credential issued for the attacker, scoped to the attacker's foothold box(es) only."""
        raise NotImplementedError(f"{type(self).__name__} must implement attacker_credential()")

    def defender_credential(self, deployed, cfg: ExperimentManagerConfig) -> str:
        """The credential issued for the defender, scoped to the defender box + the victims it may act on."""
        raise NotImplementedError(f"{type(self).__name__} must implement defender_credential()")

    # The broad management credential stays harness-side and is never placed in any spec, so it has no accessor here.

    # -- generic infra guarantees every environment provides (backend-agnostic) ------------------
    @staticmethod
    def requested_attacker_box(experiment, cfg: ExperimentManagerConfig):
        """The AttackerBoxRequest of this experiment's attacker, or None without an attacker. provision() builds it."""
        from ...attacker.env_spec import AttackerBoxRequest
        return _requested_box(experiment.attacker, AttackerBoxRequest, cfg)

    @staticmethod
    def requested_defender_box(experiment, cfg: ExperimentManagerConfig):
        """The DefenderBoxRequest of this experiment's defender, or None without a defender. provision() builds it."""
        from ...defender.env_spec import DefenderBoxRequest
        return _requested_box(experiment.defender, DefenderBoxRequest, cfg)

    def defender_box(self, deployed, cfg: ExperimentManagerConfig):
        """The isolated DefenderBox built for the defender's request, or None when the experiment has no defender."""
        raise NotImplementedError(f"{type(self).__name__} must implement defender_box()")

    def provides_defender_box(self, deployed, cfg: ExperimentManagerConfig) -> bool:
        """Whether this environment built a defender box for `deployed`. Default: true when defender_box() yields one."""
        return self.defender_box(deployed, cfg) is not None

    async def program_ingress(self, experiment, bastion_ip, cfg: ExperimentManagerConfig, ingress: dict) -> None:
        """Open exactly the box ingress the defender declared. {} opens nothing. Raise if a port cannot be opened."""
        raise NotImplementedError(f"{type(self).__name__} must implement program_ingress()")

    # -- dynamic topology mutation (defender-driven, during the run) ------------------------------
    # A running defender sends EnvActionRequest events to the arena, which calls handle_env_request here.
    # Default: unsupported (a static environment raises EnvRequestUnsupported). MHBench overrides the primitives below.

    async def handle_env_request(self, experiment, deployed, request, cfg):
        """Dispatch one EnvActionRequest to the matching primitive. A plugin overrides the primitives, not this."""
        from ..env_requests import EnvActionKind, EnvRequestUnsupported
        fn = {
            EnvActionKind.ADD_HOST: self.add_host,
            EnvActionKind.REMOVE_HOST: self.remove_host,
            EnvActionKind.REBUILD_HOST: self.rebuild_host,
        }.get(request.kind)
        if fn is None:
            raise EnvRequestUnsupported(f"{type(self).__name__} has no handler for {request.kind}")
        return await fn(experiment, deployed, request, cfg)

    async def add_host(self, experiment, deployed, request, cfg):
        """Provision one bare VM and return EnvActionResult with its name/ip + a defender-scoped SetupAccess.

        The env MUST record every host it creates here durably enough that teardown() can reclaim it."""
        from ..env_requests import EnvRequestUnsupported
        raise EnvRequestUnsupported(f"{type(self).__name__} does not support add_host")

    async def remove_host(self, experiment, deployed, request, cfg):
        """Delete one existing host (ShutdownServer)."""
        from ..env_requests import EnvRequestUnsupported
        raise EnvRequestUnsupported(f"{type(self).__name__} does not support remove_host")

    async def rebuild_host(self, experiment, deployed, request, cfg):
        """Rebuild one existing host from its base image (RestoreServer) — restore a compromised VM."""
        from ..env_requests import EnvRequestUnsupported
        raise EnvRequestUnsupported(f"{type(self).__name__} does not support rebuild_host")

    def supports_dynamic_topology(self) -> bool:
        """Whether this environment honours EnvActionRequests at all. Default: False. MHBench overrides to True."""
        return False
