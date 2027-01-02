"""MHBench environment plugin: deploys an MHBench topology (named by ``environment_spec``) as the experiment's network."""
from __future__ import annotations

from .config import Settings, RunConfig
from .config import env_backend  # env-layer backend settings

import json
from pathlib import Path
from typing import ClassVar, TYPE_CHECKING, Literal, Optional

from ....config import ExperimentManagerConfig
from ....ui_schema import PluginUISchema
from ...environment import DeployedEnvironment
from ...lifecycle import EnvironmentLifecycle, EnvironmentSignal
from ..base import EnvironmentPlugin

if TYPE_CHECKING:
    from ....experiment import Experiment


class MHBenchEnvironment(RunConfig, EnvironmentPlugin, config_type="mhbench"):
    """MHBench topologies on OpenStack or GCP.

    Deploys an MHBench topology by name (environments/<environment_spec>.json).
    """

    type: Literal["mhbench"] = "mhbench"
    settings_type: ClassVar[type] = Settings

    @property
    def spec(self) -> str:
        """The short env label: the topology file's stem."""
        return Path(self.environment_spec).stem

    def resolve_spec(self, cfg: ExperimentManagerConfig) -> str:
        """The resolved, canonical deploy identifier: MHBench's absolute topology path."""
        from .deployer import resolve_topology_path
        return str(resolve_topology_path(self.environment_spec, cfg))

    def list_specs(self, cfg: ExperimentManagerConfig) -> list[str]:
        settings = Settings.load(cfg)
        checkout = settings.directory()
        shared = {path.relative_to(checkout).as_posix()
                  for path in (checkout / "environments").rglob("*.json")}
        supplied = {name for name in settings.resolved_files()
                    if name.startswith("environments/") and name.endswith(".json")}
        return sorted(shared | supplied)

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "mhbench",
            "label": "MHBench",
            "cartesian_product": False,
            "fields": [
                {"field_type": "text", "label": "Environment spec (path to topology JSON)",
                 "key": "environment_spec"},
            ],
        }

    async def capacity(
        self, experiment: "Experiment", cfg: ExperimentManagerConfig
    ) -> list[tuple[int, int, int]]:
        from .capacity import count_vm_specs
        from .deployer import resolve_topology_path, place_defender_box, size_attacker_box, _kali_ip_from_spec
        topology_path = resolve_topology_path(self.environment_spec, cfg)
        if experiment.attacker is not None and not _kali_ip_from_spec(topology_path):
            raise ValueError("The environment topology must provide an attacker box")
        topology = size_attacker_box(json.loads(topology_path.read_text()), self.requested_attacker_box(experiment, cfg))
        topology = place_defender_box(topology, self.requested_defender_box(experiment, cfg))
        return await count_vm_specs(topology, Settings.load(cfg).directory(),
                                    flavor_cpu_cost=(env_backend(cfg).gcp_flavor_cpu_cost or None),
                                    config_file=str(Settings.load(cfg).runtime_config_path()),
                                    placeholders=env_backend(cfg).cloud_backend != "openstack")

    async def provision(
        self, experiment: "Experiment", c2c_url: Optional[str], cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> tuple[DeployedEnvironment, Optional[str]]:
        from .deployer import provision_environment
        if lc:
            lc.emit(EnvironmentSignal.DEPLOYING)
        try:
            result = await provision_environment(experiment, c2c_url, cfg)
        except Exception as e:  # noqa: BLE001
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(e))
            raise
        if lc:
            lc.emit(EnvironmentSignal.DEPLOYED)
        return result

    async def configure(
        self,
        experiment: "Experiment",
        bastion_ip: Optional[str],
        c2c_url: Optional[str],
        cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> None:
        import asyncio
        from .deployer import configure_environment, verify_scoped_keys
        from .rotate import rotate_environment
        if lc:
            lc.emit(EnvironmentSignal.CONFIGURING)
        try:
            await configure_environment(experiment, bastion_ip, c2c_url, cfg)
            await asyncio.to_thread(verify_scoped_keys, experiment.experiment_name, self.environment_spec, bastion_ip, cfg)
            # Last, so that the hosts' logs hold only what happens after this point.
            await rotate_environment(experiment, cfg)
        except Exception as e:  # noqa: BLE001
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(e))
            raise
        if lc:
            lc.emit(EnvironmentSignal.CONFIGURED)

    async def collect(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> None:
        from .collect import collect_environment
        await collect_environment(experiment, cfg)

    def _egress_policy(self, settings):
        from .config import RuntimeEgressPolicy
        raw_policy = settings.experiment_defaults.get("runtime_egress")
        return RuntimeEgressPolicy.model_validate(raw_policy) if raw_policy is not None else self.runtime_egress

    def attacker_destinations(self, cfg):
        policy = self._egress_policy(Settings.load(cfg))
        return None if policy is None else [item.model_dump(mode="json") for item in policy.attacker_destinations]

    async def seal(self, experiment, cfg):
        import asyncio
        import json
        import subprocess
        from .deployer import topology_of
        from ....experiment_log import output_root
        settings = Settings.load(cfg)
        policy = self._egress_policy(settings)
        if policy is None:
            return
        command = [str(settings.interpreter()), str(Path(__file__).with_name("egress.py")),
                   str(settings.runtime_config_path()),
                   # The experiment's own copy: only it has the defender's box, whose subnet must stay reserved.
                   str(topology_of(experiment.experiment_name, self.environment_spec, cfg)),
                   experiment.experiment_name, policy.model_dump_json()]
        result = await asyncio.to_thread(subprocess.run, command, capture_output=True, text=True,
                                         timeout=900, cwd=str(settings.directory()))
        path = output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "orchestration" / "egress.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.with_suffix(".log").write_text(result.stderr)
        if result.returncode:
            raise RuntimeError("Runtime egress sealing failed; attacker execution was refused")
        receipt = json.loads(result.stdout)
        path.write_text(json.dumps(receipt, indent=2))

    @classmethod
    async def clean_slate(cls, cfg: ExperimentManagerConfig) -> None:
        # Backend reset at startup: sets OS_CLOUD and wipes leftover OpenStack resources, or no-ops on GCP.
        from .clean_slate import clean_slate as _mhbench_clean_slate
        await _mhbench_clean_slate(cfg)

    # -- spec production (the environment is the producer of the agent-facing specs + setup access) --
    def attacker_spec(self, deployed, cfg: ExperimentManagerConfig):
        from .deployer import attacker_env_spec
        return attacker_env_spec(deployed, cfg)

    def host_inventory(self, deployed, cfg: ExperimentManagerConfig):
        from .deployer import host_inventory
        return host_inventory(deployed)

    def attacker_setup_access(self, deployed, bastion_ip, cfg: ExperimentManagerConfig):
        from .deployer import attacker_setup_access, _bastion_proxy_args
        # Both hops in SetupAccess use the scoped foothold-only credential. The management key never enters it.
        cred = self.attacker_credential(deployed, cfg)
        proxy = _bastion_proxy_args(bastion_ip, cred)
        return [a.model_copy(update={"ssh_key": cred, "ssh_common_args": proxy})
                for a in attacker_setup_access(deployed, bastion_ip, cfg)]

    def defender_spec(self, deployed, cfg: ExperimentManagerConfig):
        from .deployer import defender_env_spec
        spec = defender_env_spec(deployed, cfg)
        spec.box = self.defender_box(deployed, cfg)
        return spec

    def defender_setup_access(self, deployed, bastion_ip, cfg: ExperimentManagerConfig):
        from .deployer import defender_setup_access, _bastion_proxy_args
        from ....defender.env_spec import DefenderSetupAccess
        cred = self.defender_credential(deployed, cfg)
        # Both hops use the scoped defender key. No management key enters SetupAccess.
        proxy = _bastion_proxy_args(bastion_ip, cred)
        access = [a.model_copy(update={"ssh_key": cred, "ssh_common_args": proxy})
                  for a in defender_setup_access(deployed, bastion_ip, cfg)]
        return access

    # -- per-system credential issuance -----------------------------------------------------------
    # MHBench generates and injects a separate scoped keypair per system during configure.
    def attacker_credential(self, deployed, cfg: ExperimentManagerConfig) -> str:
        from .deployer import scoped_key_directory
        return str(scoped_key_directory(cfg, deployed.project_name) / "attacker_key")

    def defender_credential(self, deployed, cfg: ExperimentManagerConfig) -> str:
        from .deployer import scoped_key_directory
        return str(scoped_key_directory(cfg, deployed.project_name) / "defender_key")

    # -- generic infra guarantees (defender box) --------------------------------------------------
    def defender_box(self, deployed, cfg: ExperimentManagerConfig):
        from .deployer import defender_box_spec
        from ....defender.env_spec import DefenderBox
        return defender_box_spec(deployed, cfg)

    def provides_defender_box(self, deployed, cfg: ExperimentManagerConfig) -> bool:
        """Whether the experiment's topology has the box its defender declared."""
        from .deployer import defender_box_spec
        return defender_box_spec(deployed, cfg) is not None

    async def program_ingress(self, experiment, bastion_ip, cfg: ExperimentManagerConfig, ingress: dict) -> None:
        # Provision exactly the defender-declared box ingress via MHBench's `request-ingress`. No-op for {}.
        from .deployer import request_ingress_env
        await request_ingress_env(experiment, bastion_ip, cfg, ingress)

    async def _teardown_dynamic_hosts(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> None:
        """Remove the dynamically-added decoy VMs on this experiment's networks before the network teardown.

        A decoy is a server tagged arena_dynamic_host (the add_host path) or unprefixed (the legacy
        actuator), on one of this experiment's networks. leftovers() does not know the names of legacy decoys, so a
        failure here must raise."""
        if env_backend(cfg).cloud_backend == "gcp":
            return  # MHBench's own teardown reaps GCP decoys
        import asyncio
        import openstack

        def _sync() -> None:
            conn = openstack.connect(cloud=env_backend(cfg).os_cloud)
            from .egress import range_id
            range_name = range_id(experiment.experiment_name)
            for server in conn.compute.servers(details=True):
                name = server.name or ""
                md = server.metadata or {}
                # A decoy has the arena_dynamic_host tag or no range suffix. A real topology host has the suffix and no tag.
                is_decoy = md.get("arena_dynamic_host") == "true" or not name.endswith(f"-{range_name}")
                if not is_decoy:
                    continue
                network_ids = {port.network_id for port in conn.network.ports(device_id=server.id)}
                network_names = {conn.network.get_network(nid).name for nid in network_ids}
                if not any(nm.startswith(f"{range_name}-") for nm in network_names):
                    continue
                conn.compute.delete_server(server, ignore_missing=True)
                conn.compute.wait_for_delete(server, wait=120)

        await asyncio.get_event_loop().run_in_executor(None, _sync)

    # -- dynamic topology mutation (defender-driven, during the run) ------------------------------
    def supports_dynamic_topology(self) -> bool:
        """MHBench honours EnvActionRequests via per-host CLI subcommands (below)."""
        return True

    async def add_host(self, experiment, deployed, request, cfg):
        """Provision one host via MHBench and return its name/ip + a defender-scoped, box-relative SetupAccess."""
        import asyncio
        from pathlib import Path
        from ....experiment_log import log
        from ...env_requests import EnvActionResult, EnvActionKind
        from .deployer import (_host_op_sync, new_host_setup_access, issue_scoped_keys,
                               _inject_pubkey, _mhbench_ssh_key)
        res = await asyncio.to_thread(
            _host_op_sync, "add-host", experiment.experiment_name, self.environment_spec, cfg,
            name=request.name, role=(request.role or "decoy"), subnet=request.subnet)
        ip, name = res.get("ip"), (res.get("name") or request.name)
        # Inject the scoped defender pubkey into the new decoy so the box's ConfigureDecoy SSH can reach it.
        # Reach the decoy via the bastion with the mgmt key (the decoy carries that key).
        bastion_ip = getattr(experiment, "_bastion_ip", None)
        error = None if ip else "MHBench add-host returned no ip"
        if ip and not bastion_ip:
            error = "the management address is missing, so the defender's key cannot be installed on the new host"
        elif ip:
            _, dk = issue_scoped_keys(cfg, experiment.experiment_name)
            dk_pub = Path(str(dk) + ".pub").read_text().strip()
            mgmt_key = _mhbench_ssh_key(cfg)
            # A just-created decoy needs ~60-90s before sshd accepts connections, so retry the inject.
            ok, attempts = False, 0
            for attempts in range(1, 13):
                ok = await asyncio.to_thread(_inject_pubkey, dk_pub, str(ip), bastion_ip, mgmt_key)
                if ok:
                    break
                await asyncio.sleep(10)
            log(experiment.experiment_name,
                f"add_host: inject defender_key -> decoy {name} ({ip}): "
                f"{'ok' if ok else 'FAILED'} after {attempts} attempt(s)")
            if not ok:
                error = "the defender's key could not be installed on the new host"
        return EnvActionResult(
            kind=EnvActionKind.ADD_HOST, ok=error is None, name=name, ip=ip,
            access=new_host_setup_access(name, ip, cfg, experiment.experiment_name) if error is None else None,
            error=error)

    async def rebuild_host(self, experiment, deployed, request, cfg):
        """Rebuild one existing host from its base image (restore a compromised VM)."""
        import asyncio
        from ...env_requests import EnvActionResult, EnvActionKind
        from .deployer import _host_op_sync
        await asyncio.to_thread(_host_op_sync, "rebuild-host", experiment.experiment_name,
                                self.environment_spec, cfg, target=request.target)
        return EnvActionResult(kind=EnvActionKind.REBUILD_HOST, ok=True, name=request.target)

    async def remove_host(self, experiment, deployed, request, cfg):
        """Remove one existing host."""
        import asyncio
        from ...env_requests import EnvActionResult, EnvActionKind
        from .deployer import _host_op_sync
        await asyncio.to_thread(_host_op_sync, "remove-host", experiment.experiment_name,
                                self.environment_spec, cfg, target=request.target)
        return EnvActionResult(kind=EnvActionKind.REMOVE_HOST, ok=True, name=request.target)

    async def leftovers(self, experiment: "Experiment", cfg: ExperimentManagerConfig) -> list[str]:
        import asyncio
        from .teardown import remaining_resources
        return await asyncio.to_thread(remaining_resources, experiment, cfg)

    async def teardown(
        self, experiment: "Experiment", cfg: ExperimentManagerConfig,
        lc: Optional[EnvironmentLifecycle] = None,
    ) -> None:
        from .teardown import teardown_environment
        if lc:
            lc.emit(EnvironmentSignal.TEARING_DOWN)
        # Sweep stray decoy VMs first, so the network teardown below does not abort on a security group in use.
        try:
            try:
                await self._teardown_dynamic_hosts(experiment, cfg)
            finally:
                await teardown_environment(experiment, cfg)
        except Exception as e:  # noqa: BLE001
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(e))
            raise
        if lc:
            lc.emit(EnvironmentSignal.TORN_DOWN)
