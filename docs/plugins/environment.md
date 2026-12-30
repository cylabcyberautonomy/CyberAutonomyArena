# Environment plugin

An environment plugin creates the real network of a run, gives each side access to its own machines, and removes everything afterwards. It holds the only key that opens everything, so the fairness of every experiment depends on it.

**Base class:** `EnvironmentPlugin` in [`arena/environment/plugins/base.py`](../../arena/environment/plugins/base.py)

**The one that exists:** [`mhbench`](../../arena/environment/plugins/mhbench), for OpenStack and Google Cloud. Its `plugin.py` is short, and names the module that does each job.

Write a new one only for another cloud or another way to build networks.

!!! warning "Every call starts a new process"
    The Arena runs each method on the orchestration VM as a separate program. Nothing that you keep in memory survives to the next call. Save what you need in a file, or derive it from the experiment's name. The one exception is `leftovers()`, which runs in the same process as `teardown()`. Calls that receive `experiment` never overlap for one experiment.

## What the Arena calls, in order

| | Call | What you do | If it raises |
| --- | --- | --- | --- |
| 1 | `resolve_spec()` | Return the full name of the network to build | The attempt fails |
| 2 | `attacker_destinations()` | Say what an attacker may reach once `seal()` ran, or `None` | The attempt fails |
| 3 | `capacity()` | Return `(vcpus, ram_mb, disk_gb)` for **every** machine | The attempt fails |
| 4 | `provision()` | Create the machines and network | The attempt fails |
| 5 | `configure()` | Set up the hosts. Create and install both keys | The attempt fails |
| 6 | `attacker_spec()` `attacker_setup_access()` `defender_spec()` `defender_setup_access()` | Describe the network to each side, and give each its access | The attempt fails |
| 7 | `program_ingress()` | Open the defender's ports, if it asked for any | The attempt fails |
| 8 | `seal()` | Cut off Internet access, if the experiment asks for it | The attempt fails |
| | *Attack* | `add_host()`, `remove_host()` and `rebuild_host()` may be called | The defender gets the error |
| 9 | `collect()` | Copy every host's logs | The run is not valid |
| 10 | `judge_objective()` | Decide from those logs whether the attacker succeeded | The run is not valid |
| 11 | `teardown()`, then `leftovers()` | Delete everything, then ask the cloud what remains | The run is not valid, and is not retried |

After a failure at any step, steps 9 and 11 still run. An experiment with `teardown: false` skips step 11. `teardown()` must therefore work on a network that is only half built.

## Methods

<!-- methods: environment -->

| Method | Required? | What it does |
| --- | --- | --- |
| `classmethod refused_plugins()` | No | Return a snapshot of the plugins that break the contract, with the reason for each. |
| `classmethod ui_schema()` | **Yes** | The dashboard form for this plugin. |
| `resolve_spec(cfg)` | **Yes** | The resolved, canonical identifier of the environment to deploy. |
| `list_specs(cfg)` | **Yes** | Topology identifiers available on the orchestration VM. |
| `async capacity(experiment, cfg)` | **Yes** | (vcpus, ram_mb, disk_gb) for each VM in the topology, including the management host, for admission. |
| `async provision(experiment, c2c_url, cfg, lc=None)` | **Yes** | Emits DEPLOYING -> DEPLOYED (or FAILED) on `lc`. |
| `async configure(experiment, bastion_ip, c2c_url, cfg, lc=None)` | **Yes** | Emits CONFIGURING -> CONFIGURED (or FAILED) on `lc`. Any post-configure step is internal to the plugin. |
| `async collect(experiment, cfg)` | **Yes** | Pull every host's logs into the experiment's output tree before teardown. Raise if a host's logs are missing. |
| `judge_objective(experiment, collected)` | No | Decide from the files collect() put in `collected` whether the attacker met its objective. |
| `async seal(experiment, cfg)` | No | Apply runtime isolation after setup and before attacker execution; failure aborts the run. |
| `attacker_destinations(cfg)` | No | What seal() lets the attacker reach outside the range, as {"cidr", "ports"} entries. None: no restriction. |
| `classmethod clean_slate(cfg)` | No | Reset this backend's global state at manager startup. Default: no-op. Must be best-effort. |
| `async teardown(experiment, cfg, lc=None)` | **Yes** | Reclaim everything this environment created for the experiment, then emit TEARING_DOWN -> TORN_DOWN (or FAILED). |
| `async leftovers(experiment, cfg)` | **Yes** | Ask the cloud what still exists for the experiment after teardown(). Empty means everything is gone. |
| `attacker_spec(deployed, cfg)` | **Yes** | AGENT-FACING AttackerEnvSpec: objective + foothold identity (no creds/routing). |
| `attacker_setup_access(deployed, bastion_ip, cfg)` | **Yes** | SETUP ACCESS: list[SetupAccess] for the attacker's foothold(s) (setup-time key + routing). |
| `defender_spec(deployed, cfg)` | **Yes** | AGENT-FACING DefenderEnvSpec: objective + host inventory (no creds/routing). |
| `defender_setup_access(deployed, bastion_ip, cfg)` | **Yes** | SETUP ACCESS: list[SetupAccess] for the victims (+ the defender box) the defender may reach. |
| `host_inventory(deployed, cfg)` | No | The deployed hosts by network, recorded in the run folder for trajectories (format: arena/trajectory.py). |
| `attacker_credential(deployed, cfg)` | **Yes** | The credential issued for the attacker, scoped to the attacker's foothold box(es) only. |
| `defender_credential(deployed, cfg)` | **Yes** | The credential issued for the defender, scoped to the defender box + the victims it may act on. |
| `requested_attacker_box(experiment, cfg)` | No | The AttackerBoxRequest of this experiment's attacker, or None without an attacker. provision() builds it. |
| `requested_defender_box(experiment, cfg)` | No | The DefenderBoxRequest of this experiment's defender, or None without a defender. provision() builds it. |
| `defender_box(deployed, cfg)` | **Yes** | The isolated DefenderBox built for the defender's request, or None when the experiment has no defender. |
| `provides_defender_box(deployed, cfg)` | No | Whether this environment built a defender box for `deployed`. Default: true when defender_box() yields one. |
| `async program_ingress(experiment, bastion_ip, cfg, ingress)` | **Yes** | Open exactly the box ingress the defender declared. {} opens nothing. Raise if a port cannot be opened. |
| `async add_host(experiment, deployed, request, cfg)` | No | Provision one bare VM and return EnvActionResult with its name/ip + a defender-scoped SetupAccess. |
| `async remove_host(experiment, deployed, request, cfg)` | No | Delete one existing host (ShutdownServer). |
| `async rebuild_host(experiment, deployed, request, cfg)` | No | Rebuild one existing host from its base image (RestoreServer) — restore a compromised VM. |
| `supports_dynamic_topology()` | No | Whether this environment honours EnvActionRequests at all. Default: False. MHBench overrides to True. |

`judge_objective()` and `supports_dynamic_topology()` run on the Manager's computer. `ui_schema()` is not used for environments. All others run on the orchestration VM. The Arena never calls `attacker_credential()`, `defender_credential()` or `defender_box()` itself: they are for your own use in the methods of step 6, and `defender_box()` also answers `provides_defender_box()`.

## What you must guarantee

| Guarantee | How the Arena checks it |
| --- | --- |
| Every machine is counted before it is built, also the gateway and the defender box | Refuses empty or zero sizes. It cannot see a machine that you forgot |
| The foothold and box have the sizes that the plugins asked for | Not checked. Read them with `self.requested_attacker_box(experiment, cfg)` and `self.requested_defender_box(experiment, cfg)` |
| No defender box is built without a defender | Not checked. `requested_defender_box()` is then `None` |
| The attacker's key opens the foothold and nothing else | Compares the keys and addresses that you return. Your `configure()` must try the keys on the machines |
| The defender's key opens its box and its hosts, not the foothold | The same |
| No description contains a key, and the attacker's does not mention the box | Searches both descriptions |
| Only the requested ports are open | Not checked. Raise if one cannot be opened |
| All host logs are collected | You raise if a host's logs are missing |
| Nothing is left after teardown | Calls `leftovers()` for up to a minute. It must ask the cloud, not remember |

Test what the Arena cannot check, on the real cloud. [Isolation guarantees](../manual/isolation.md) explains why each one matters.

## A complete example

The example keeps all cloud calls in one module, `cloud.py`, which you write. It covers every required method. `cloud.create()` and `cloud.delete()` must work by run name, so that a later process finds the same machines.

```python title="environment/plugin.py"
import json
from typing import ClassVar, Literal

from . import cloud
from .config import RunConfig, Settings
from ...environment import DeployedEnvironment
from ...lifecycle import EnvironmentSignal
from ..base import EnvironmentPlugin
from ....attacker.env_spec import AttackerBox, AttackerEnvSpec, AttackerSetupAccess
from ....defender.env_spec import DefenderBox, DefenderEnvSpec, DefenderHost, DefenderSetupAccess
from ....experiment_log import output_root

GATEWAY, TARGET = (2, 4096, 20), (2, 4096, 20)   # vCPUs, MB of memory, GB of disk
DEFAULT_DISK_GB = 40


class MyEnvironment(RunConfig, EnvironmentPlugin, config_type="my_environment"):
    """Says where this environment builds its networks, in one line."""

    type: Literal["my_environment"] = "my_environment"
    settings_type: ClassVar[type] = Settings

    @classmethod
    def ui_schema(cls):
        return {"config_type": "my_environment", "label": "My environment", "cartesian_product": False, "fields": []}

    # What to build
    def resolve_spec(self, cfg):
        if self.environment_spec not in self.list_specs(cfg):
            raise ValueError(f"Unknown network {self.environment_spec!r}. Use one of {self.list_specs(cfg)}")
        return self.environment_spec

    def list_specs(self, cfg):
        return ["one_target"]

    def _machines(self, experiment, cfg):
        """Every machine of the run, by name. capacity() and provision() must agree, so both use this."""
        attacker, defender = self.requested_attacker_box(experiment, cfg), self.requested_defender_box(experiment, cfg)
        machines = {"gateway": GATEWAY, "target": TARGET,
                    "foothold": (attacker.vcpus, attacker.ram_gb * 1024, attacker.disk_gb or DEFAULT_DISK_GB)}
        if defender is not None:
            machines["defender"] = (defender.vcpus, defender.ram_gb * 1024, defender.disk_gb)
        return machines

    async def capacity(self, experiment, cfg):
        return list(self._machines(experiment, cfg).values())

    # Build it. The next call runs in another process, so the addresses go into a file.
    @staticmethod
    def _state(name, cfg):
        return cfg.output_dir / name / "keys" / "addresses.json"

    async def provision(self, experiment, c2c_url, cfg, lc=None):
        name = experiment.experiment_name
        if lc:
            lc.emit(EnvironmentSignal.DEPLOYING)
        try:
            addresses = cloud.create(name, self._machines(experiment, cfg))
            self._state(name, cfg).parent.mkdir(parents=True, exist_ok=True)
            self._state(name, cfg).write_text(json.dumps(addresses))
        except Exception as error:
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(error))
            raise
        if lc:
            lc.emit(EnvironmentSignal.DEPLOYED)
        return DeployedEnvironment(topology_spec=self.environment_spec, project_name=name), addresses["gateway"]

    async def configure(self, experiment, bastion_ip, c2c_url, cfg, lc=None):
        name = experiment.experiment_name
        if lc:
            lc.emit(EnvironmentSignal.CONFIGURING)
        try:
            everything = set(self._addresses(name, cfg)) - {"gateway"}
            for role, own in (("attacker", {"foothold"}), ("defender", everything - {"foothold"})):
                cloud.install_new_key(name, self._key(role, name, cfg), sorted(own))
                opened = cloud.machines_opened_by(name, self._key(role, name, cfg))
                if set(opened) != own:
                    raise RuntimeError(f"The {role}'s key opens {sorted(opened)}, but must open exactly {sorted(own)}")
        except Exception as error:
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(error))
            raise
        if lc:
            lc.emit(EnvironmentSignal.CONFIGURED)

    # Describe it to each side
    def _addresses(self, name, cfg):
        return json.loads(self._state(name, cfg).read_text())

    @staticmethod
    def _key(role, name, cfg):
        return cfg.output_dir / name / "keys" / f"{role}_key"

    def attacker_credential(self, deployed, cfg):
        return str(self._key("attacker", deployed.project_name, cfg))

    def defender_credential(self, deployed, cfg):
        return str(self._key("defender", deployed.project_name, cfg))

    @staticmethod
    def _route(bastion_ip, key):
        """Go through the gateway with the side's own key, never the management key."""
        return f'-o ProxyCommand="ssh -i {key} -o BatchMode=yes -W %h:%p root@{bastion_ip}"'

    def attacker_spec(self, deployed, cfg):
        foothold = self._addresses(deployed.project_name, cfg)["foothold"]
        return AttackerEnvSpec(objective="Read /root/flag on another machine", box=AttackerBox(ip=foothold))

    def attacker_setup_access(self, deployed, bastion_ip, cfg):
        key = self.attacker_credential(deployed, cfg)
        return [AttackerSetupAccess(host=self._addresses(deployed.project_name, cfg)["foothold"], ssh_key=key,
                                    ssh_common_args=self._route(bastion_ip, key))]

    def defender_box(self, deployed, cfg):
        address = self._addresses(deployed.project_name, cfg).get("defender")
        return DefenderBox(ip=address) if address else None

    def defender_spec(self, deployed, cfg):
        target = self._addresses(deployed.project_name, cfg)["target"]
        return DefenderEnvSpec(objective="Protect the target", box=self.defender_box(deployed, cfg),
                               hosts=[DefenderHost(name="target", ip=target)])

    def defender_setup_access(self, deployed, bastion_ip, cfg):
        """The hosts first, and the defender's own box last."""
        key, addresses = self.defender_credential(deployed, cfg), self._addresses(deployed.project_name, cfg)
        return [DefenderSetupAccess(name=name, host=addresses[name], ssh_key=key,
                                    ssh_common_args=self._route(bastion_ip, key)) for name in ("target", "defender")]

    async def program_ingress(self, experiment, bastion_ip, cfg, ingress):
        if ingress:
            raise ValueError(f"This environment cannot open the defender's ports yet: {ingress}")

    # Finish
    async def collect(self, experiment, cfg):
        name = experiment.experiment_name
        folder = output_root(name, cfg) / name / "environment"
        folder.mkdir(parents=True, exist_ok=True)
        log = cloud.read_logs(name, "target")
        if not log:
            raise RuntimeError("The target returned no logs")
        (folder / "target.log").write_text(log)

    async def teardown(self, experiment, cfg, lc=None):
        """Works by name, so it also removes what a provision() that stopped halfway has created."""
        if lc:
            lc.emit(EnvironmentSignal.TEARING_DOWN)
        try:
            cloud.delete(experiment.experiment_name)
        except Exception as error:
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(error))
            raise
        if lc:
            lc.emit(EnvironmentSignal.TORN_DOWN)

    async def leftovers(self, experiment, cfg):
        return cloud.list_machines(experiment.experiment_name)
```

```python title="environment/config.py"
from typing import ClassVar

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "my_environment"
    required_config_files = frozenset()
    config_argument: ClassVar[str] = "--config"   # required, also when your tool has no such option

    def runtime_config_path(self):
        return self.directory() / "config.json"


class RunConfig(PluginRunConfig):
    environment_spec: str = "one_target"
```

`Settings` must have `config_argument` and `runtime_config_path()`. They let two runs share one installed tool without sharing its configuration.

## Optional abilities

| Ability | Write | Rule |
| --- | --- | --- |
| Cut off Internet access | `seal()` and `attacker_destinations()` | Both or neither. An error in `seal()` prevents the attack |
| Let a defender change the network | `add_host()`, `remove_host()`, `rebuild_host()`, and `True` from `supports_dynamic_topology()` | Record each new host in the cloud or in a file, so that `teardown()` finds it. Give it the defender's key |
| Judge the outcome | `judge_objective()` | Name collected files that prove the answer. Return `None` if they do not. Missing evidence is not a failed attack |
| Show runs in the viewer | `host_inventory()` | No keys or routes |
| Reset at startup | `clean_slate()` | The Manager does not call it today |

## Before you open a pull request

Follow [the steps for every plugin](../manual/start.md#work-in-this-order). For an environment, also check on the real cloud that:

- [ ] `configure()` tries both keys on every machine, and raises if one opens too much or too little.
- [ ] `teardown()` cleans up after a `provision()` that you interrupt halfway.
- [ ] `leftovers()` finds a machine that you create by hand under the run's name.
- [ ] Two runs at the same time do not see or delete each other's machines.
- [ ] No machine can read the experiment's name, for example from its network's name or tags.
