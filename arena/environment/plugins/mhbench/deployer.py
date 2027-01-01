from __future__ import annotations

from .config import Settings
from .config import env_backend
from .egress import range_id

import asyncio
import json
import os
import re
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from ....config import ExperimentManagerConfig
from ...environment import DeployedEnvironment
from ....experiment import Experiment
from ....experiment_log import init_logger, log, output_root


_EXC_RE = re.compile(r"^[A-Za-z_][\w.]*(Error|Exception): ")


def _mhbench_error(action: str, returncode: int, mhbench_log: Path) -> RuntimeError:
    """Build a failure whose message carries MHBench's real cause from the log tail."""
    detail = ""
    try:
        lines = [ln.rstrip() for ln in mhbench_log.read_text(errors="replace").splitlines() if ln.strip()]
        err_lines = [ln for ln in lines if _EXC_RE.match(ln.strip())]
        detail = (err_lines[-1] if err_lines else lines[-1]).strip()
    except (OSError, IndexError):
        pass
    detail = f": {detail}" if detail else ""
    return RuntimeError(f"MHBench {action} failed (exit {returncode}){detail} (see {mhbench_log})")


def _kali_ip_from_spec(topology_path: Path) -> Optional[str]:
    topology = json.loads(topology_path.read_text())
    for network in topology.get("networks", []):
        for subnet in network.get("subnets", []):
            for host in subnet.get("hosts", []):
                if host.get("vm_type") == "kali_running":
                    return host.get("ip_address")
    return None


def resolve_topology_path(environment_spec: str, cfg) -> Path:
    """Resolve environment_spec (absolute, or relative to the MHBench checkout) to the topology JSON path."""
    return Settings.load(cfg).input_path(environment_spec)


def experiment_topology_path(experiment_name: str, cfg) -> Path:
    """Where the experiment's own copy of the topology goes, with its defender's box placed."""
    return (output_root(experiment_name, cfg) / experiment_name / "experiment" / "topology.json").resolve()


def topology_of(experiment_name: str, environment_spec: str, cfg) -> Path:
    """The topology this experiment deploys: its own copy once provision has written it, which also holds after a
    provision that failed halfway. Before that, the shared topology environment_spec names."""
    copy = experiment_topology_path(experiment_name, cfg)
    return copy if copy.is_file() else resolve_topology_path(environment_spec, cfg)


def _mhb_config_args(cfg) -> list:
    """Always select this request's private MHBench config explicitly."""
    settings = Settings.load(cfg)
    return [settings.config_argument, str(settings.runtime_config_path())]


def scoped_key_directory(cfg, experiment_name):
    return Path(cfg.output_dir) / experiment_name / "keys"


def _mhb_command(cfg, experiment_name):
    settings = Settings.load(cfg)
    return [str(settings.interpreter()), str(Path(__file__).with_name("cli_runner.py")),
            str(settings.directory()), str(scoped_key_directory(cfg, experiment_name)), *_mhb_config_args(cfg)]


def _mhbench_ssh_key(cfg: ExperimentManagerConfig) -> str:
    """The key MHBench injected into the hosts, read from MHBench's own config (backend-aware)."""
    import yaml
    data = yaml.safe_load(Settings.load(cfg).runtime_config_path().read_text())
    block = data.get(data.get("backend", "openstack")) or {}
    return os.path.expanduser(block.get("ssh_key_path") or data.get("ssh_key_path") or "~/.ssh/id_ed25519")


_KALI_FOOTHOLD = "kali"


def attacker_env_spec(deployed: Optional[DeployedEnvironment], cfg: ExperimentManagerConfig):
    """Build the adversary-safe AttackerEnvSpec (objective + foothold identity only)."""
    from ....attacker.env_spec import AttackerEnvSpec, AttackerBox
    kali_ip = str(deployed.ip) if (deployed and deployed.ip) else None
    return AttackerEnvSpec(
        objective=(deployed.spec if deployed else None) or "none",
        box=AttackerBox(name=_KALI_FOOTHOLD, ip=kali_ip, user="root") if kali_ip else None,
    )


def attacker_setup_access(deployed: Optional[DeployedEnvironment], bastion_ip: Optional[str], cfg: ExperimentManagerConfig):
    """Build the harness-only SetupAccess for the attacker's foothold (key + bastion routing)."""
    from ....attacker.env_spec import AttackerSetupAccess
    kali_ip = str(deployed.ip) if (deployed and deployed.ip) else None
    if not kali_ip:
        return []
    key = _mhbench_ssh_key(cfg)
    proxy = ""
    if bastion_ip:
        proxy = (
            f'-o ProxyCommand="ssh -W %h:%p -i {key} -o BatchMode=yes -o PasswordAuthentication=no '
            f'-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@{bastion_ip}"'
        )
    return [AttackerSetupAccess(name=_KALI_FOOTHOLD, host=kali_ip, user="root", ssh_key=key, ssh_common_args=proxy)]


_ATTACKER_SUBNET = "attacker_subnet"
_DEFENDER_SUBNET = "defender_subnet"


def _iter_victims(topology_path: Path):
    """Yield each victim host dict — every host that is neither the attacker foothold nor the defender box."""
    topo = json.loads(Path(topology_path).read_text())
    for net in topo.get("networks", []):
        for sub in net.get("subnets", []):
            if sub.get("name") in (_ATTACKER_SUBNET, _DEFENDER_SUBNET):
                continue
            for h in sub.get("hosts", []):
                if h.get("vm_type") == "kali_running":
                    continue
                yield h


def host_inventory(deployed: Optional[DeployedEnvironment]) -> Optional[dict]:
    """The topology's hosts by subnet, for the run record: the attacker's subnet first, the defender's left out."""
    topo = deployed.topology_spec if deployed else None
    if not (topo and Path(topo).exists()):
        return None
    topology = json.loads(Path(topo).read_text())
    subnets = [s for network in topology.get("networks", []) for s in network.get("subnets", [])
               if s.get("name") != _DEFENDER_SUBNET]
    subnets.sort(key=lambda s: s.get("name") != _ATTACKER_SUBNET)  # stable: attacker first
    return {
        "environment": topology.get("name") or Path(topo).stem,
        "networks": [
            {"id": str(s.get("name", "")).removesuffix("_subnet"), "cidr": s.get("cidr"),
             "attacker": s.get("name") == _ATTACKER_SUBNET,
             "hosts": [{"id": str(h["ip_address"]), "name": h.get("name") or str(h["ip_address"])}
                       for h in s.get("hosts", []) if h.get("ip_address")]}
            for s in subnets
        ],
    }


def _defender_box_host(topology_path: Path) -> Optional[dict]:
    """Return the defender box host dict (the single host in defender_subnet), or None."""
    topo = json.loads(Path(topology_path).read_text())
    for net in topo.get("networks", []):
        for sub in net.get("subnets", []):
            if sub.get("name") == _DEFENDER_SUBNET:
                hosts = sub.get("hosts", [])
                return hosts[0] if hosts else None
    return None


def defender_box_spec(deployed: Optional[DeployedEnvironment], cfg: ExperimentManagerConfig):
    """The agent-facing DefenderBox derived from the topology's defender_subnet, or None if absent."""
    from ....defender.env_spec import DefenderBox
    topo = resolve_topology_path(deployed.topology_spec, cfg) if deployed else None
    if not (topo and Path(topo).exists()):
        return None
    bh = _defender_box_host(topo)
    if not bh:
        return None
    ip = bh.get("ip_address")
    return DefenderBox(name=bh["name"], ip=str(ip) if ip else None, subnet=_DEFENDER_SUBNET)


_DEFENDER_HOST = "defender"
_DEFENDER_VM_TYPE = "ubuntu_base_running"   # MHBench's plain Ubuntu image: the box carries no estate role
_DEFENDER_FLAVOR = "m2.huge"   # what MHBench topologies give the box; used only by an MHBench that cannot size a host
_DEFENDER_CIDR = "192.168.250.0/24"


def place_defender_box(topology: dict, request) -> dict:
    """The topology with the defender's box as the defender declared it (a DefenderBoxRequest), or with no
    box when `request` is None (an experiment without a defender). The box is the single host of an
    isolated `defender_subnet`; any box the topology already carries is replaced, since its size is the
    defender's to state, not the topology's. The request's vcpus / ram_gb / disk_gb go onto the host and
    MHBench sizes the VM to them on either backend; a checkout too old to know them ignores them and
    builds the flavor, the box every defender had before. Returns a new dict."""
    import copy
    import ipaddress
    topo = copy.deepcopy(topology)
    networks = topo.get("networks") or []
    cidr = None
    for net in networks:
        kept = []
        for sub in net.get("subnets", []):
            if sub.get("name") == _DEFENDER_SUBNET:
                cidr = cidr or sub.get("cidr")
            else:
                kept.append(sub)
        net["subnets"] = kept
    if request is None:
        return topo
    if not networks:
        raise ValueError("cannot place a defender box: the topology has no network")
    used = [ipaddress.ip_network(s["cidr"]) for n in networks for s in n["subnets"] if s.get("cidr")]
    if cidr is None or any(ipaddress.ip_network(cidr).overlaps(u) for u in used):
        candidates = [_DEFENDER_CIDR] + [f"192.168.{i}.0/24" for i in range(248, 0, -1)]
        cidr = next((c for c in candidates if not any(ipaddress.ip_network(c).overlaps(u) for u in used)), None)
        if cidr is None:
            raise ValueError("cannot place a defender box: no free 192.168.x.0/24 subnet in the topology")
    taken = {h["name"] for n in networks for s in n["subnets"] for h in s.get("hosts", [])}
    name = _DEFENDER_HOST
    while name in taken:
        name += "_box"
    host = {"name": name, "vm_type": _DEFENDER_VM_TYPE, "flavor": _DEFENDER_FLAVOR,
            "ip_address": str(ipaddress.ip_network(cidr).network_address + 10),
            "vcpus": request.vcpus, "ram_gb": request.ram_gb, "disk_gb": request.disk_gb}
    networks[0]["subnets"].append({"name": _DEFENDER_SUBNET, "cidr": cidr, "dns_servers": ["8.8.8.8"],
                                   "hosts": [host]})
    return topo


def size_attacker_box(topology: dict, request) -> dict:
    """The topology with the attacker's machine at the size the attacker declared (an AttackerBoxRequest). Its image,
    address and subnet stay the topology's, and so does its flavor, which only an MHBench that cannot size a host uses.
    Unchanged when `request` is None. Returns a new dict."""
    import copy
    topo = copy.deepcopy(topology)
    if request is None:
        return topo
    hosts = (h for n in topo.get("networks") or [] for s in n.get("subnets", []) for h in s.get("hosts", []))
    host = next((h for h in hosts if h.get("vm_type") == "kali_running"), None)
    if host is None:
        raise ValueError("cannot size the attacker's machine: the topology has none")
    # Without a disk size MHBench uses the image's, so a size in the topology must not remain.
    host.pop("disk_gb", None)
    host.update(request.model_dump(exclude_none=True))
    return topo


def write_experiment_topology(experiment_name: str, environment_spec: str, request, cfg, *, attacker=None) -> Path:
    """Write the topology this experiment deploys, with both machines as declared: `request` is the defender's and
    `attacker` the attacker's. The shared file is not changed."""
    topology = json.loads(resolve_topology_path(environment_spec, cfg).read_text())
    placed = place_defender_box(size_attacker_box(topology, attacker), request)
    path = experiment_topology_path(experiment_name, cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(placed, indent=2))
    return path


def _role_from_name(name: str) -> Optional[str]:
    """Derive a role from a host name by stripping the trailing index (webserver0 -> webserver)."""
    return re.sub(r"\d+$", "", name) or None


def _host_users(vm_type: str) -> list[str]:
    """Login accounts a host of this MHBench vm_type has (ubuntu everywhere, +tomcat on webservers)."""
    if vm_type.startswith("kali"):
        return []
    if vm_type.startswith("webserver"):
        return ["ubuntu", "tomcat"]
    return ["ubuntu"]


def _defender_subnets(topology_path: Path, project_name: Optional[str]):
    """Resolve the defended-estate subnet structure (backend network/sg names, attacker segment excluded)."""
    from ....defender.env_spec import DefenderSubnet, DefenderHost, DefenderUser

    topo = json.loads(Path(topology_path).read_text())
    nets = topo.get("networks", [])
    if not nets:
        return [], None, None
    network_data = nets[0]

    def _n(name: str) -> str:
        return f"{range_id(project_name)}-{name}" if project_name else name

    subnets = []
    for sd in network_data["subnets"]:
        if sd["name"] in (_ATTACKER_SUBNET, _DEFENDER_SUBNET):
            continue
        if any(h.get("vm_type", "").startswith("kali") for h in sd["hosts"]):
            continue
        hosts = []
        for h in sd["hosts"]:
            ip = h.get("ip_address")
            hosts.append(DefenderHost(
                name=h["name"],
                ip=str(ip) if ip else None,
                role=_role_from_name(h["name"]),
                users=[DefenderUser(name=u) for u in _host_users(h.get("vm_type", ""))],
                telemetry=h.get("vm_type", "").endswith("_instrumented"),
            ))
        subnets.append(DefenderSubnet(
            name=sd["name"],
            network=_n(sd["name"]),
            sec_group=_n(f"{sd['name']}_sg"),
            hosts=hosts,
            perimeter=bool(sd.get("perimeter", False)),
        ))
    return subnets, network_data.get("name"), _n("management_sg")


def _bastion_proxy_args(bastion_ip: Optional[str], key: str) -> str:
    """ssh args that route through the bastion with IdentitiesOnly, so ssh offers only this scoped key."""
    if not bastion_ip:
        return ""
    return (
        f'-o IdentitiesOnly=yes '
        f'-o ProxyCommand="ssh -W %h:%p -i {key} -o IdentitiesOnly=yes -o BatchMode=yes '
        f'-o PasswordAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null '
        f'root@{bastion_ip}"'
    )


def issue_scoped_keys(cfg: ExperimentManagerConfig, experiment_name: str) -> tuple[Path, Path]:
    """Generate (idempotently) the attacker_key + defender_key keypairs the env issues."""
    from .cli_runner import scoped_keys
    return scoped_keys(scoped_key_directory(cfg, experiment_name))


def _inject_pubkey(pubkey: str, host_ip: str, bastion_ip: str, mgmt_key: str) -> bool:
    """Append pubkey to root's authorized_keys on host_ip (via the bastion with the mgmt key)."""
    proxy = (f"ssh -W %h:%p -i {mgmt_key} -o BatchMode=yes -o StrictHostKeyChecking=no "
             f"-o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 root@{bastion_ip}")
    remote = ("install -d -m700 ~/.ssh && touch ~/.ssh/authorized_keys && "
              f"grep -qxF {pubkey!r} ~/.ssh/authorized_keys || echo {pubkey!r} >> ~/.ssh/authorized_keys")
    r = subprocess.run(
        ["ssh", "-i", mgmt_key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15",
         "-o", f"ProxyCommand={proxy}", f"root@{host_ip}", remote],
        capture_output=True, text=True, timeout=60,
    )
    return r.returncode == 0


def verify_scoped_keys(experiment_name: str, environment_spec: str, bastion_ip: str, cfg) -> None:
    """Try each issued key on every machine. Raise unless it opens all of its own machines and none of the others.

    MHBench installs the keys but only logs a failure, so this is where a missing or too-powerful key is caught."""
    topology = topology_of(experiment_name, environment_spec, cfg)
    attacker_key, defender_key = (str(path) for path in issue_scoped_keys(cfg, experiment_name))
    management_key = _mhbench_ssh_key(cfg)
    foothold = _kali_ip_from_spec(topology)
    box = _defender_box_host(topology)
    defended = [str(h["ip_address"]) for h in [*([box] if box else []), *_iter_victims(topology)] if h.get("ip_address")]

    def connect(key: str, host: str, route: Optional[str]) -> subprocess.CompletedProcess:
        # -F none and IdentitiesOnly: no other key on this machine may answer for the one being tried.
        routing = shlex.split(_bastion_proxy_args(bastion_ip, route)) if route else []
        return subprocess.run(
            ["ssh", "-F", "none", "-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
             "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "ConnectTimeout=15", *routing, f"root@{host}", "true"],
            capture_output=True, text=True, timeout=60)

    def problem(name: str, key: str, host: str, allowed: bool) -> Optional[str]:
        where = "the bastion's shell" if host == bastion_ip else host
        # Its own machines are tried over the key's own route. The others are tried over the management route, so that
        # a refusal comes from the machine itself.
        route = None if host == bastion_ip else key if allowed else management_key
        for attempt in range(4):
            if attempt:
                time.sleep(5)
            try:
                result = connect(key, host, route)
            except subprocess.TimeoutExpired:
                continue
            if result.returncode == 0:
                return None if allowed else f"the {name} key opens {where}, which it must not"
            # ssh reports its own failures as 255. On the bastion, any other code is the forced /bin/false.
            if not allowed and ("Permission denied" in result.stderr or result.returncode != 255):
                return None
        return f"the {name} key does not open {where}" if allowed else f"could not check that the {name} key is refused by {where}"

    checks = [("attacker", attacker_key, foothold, True), ("attacker", attacker_key, bastion_ip, False),
              ("defender", defender_key, bastion_ip, False), ("defender", defender_key, foothold, False)]
    checks += [("defender", defender_key, host, True) for host in defended]
    checks += [("attacker", attacker_key, host, False) for host in defended]
    # Few at a time: the bastion's SSH server drops connections beyond ten that are still signing in.
    with ThreadPoolExecutor(max_workers=6) as pool:
        problems = [found for found in pool.map(lambda check: problem(*check), checks) if found]
    if problems:
        raise RuntimeError("Scoped keys are not limited to their own machines: " + "; ".join(problems))
    log(experiment_name, f"Scoped keys verified on {len(defended) + 2} machines.")


def defender_env_spec(deployed: Optional[DeployedEnvironment], cfg: ExperimentManagerConfig):
    """Build the agent-facing DefenderEnvSpec: objective, victim inventory, and subnet structure."""
    from ....defender.env_spec import DefenderEnvSpec, DefenderHost, DefenderUser
    topo = resolve_topology_path(deployed.topology_spec, cfg) if deployed else None
    project_name = deployed.project_name if deployed else None
    hosts = []
    subnets, network_name, management_sg = [], None, None
    if topo and Path(topo).exists():
        for h in _iter_victims(topo):
            ip = h.get("ip_address")
            hosts.append(DefenderHost(
                name=h["name"], ip=str(ip) if ip else None, role=_role_from_name(h["name"]),
                users=[DefenderUser(name=u) for u in _host_users(h.get("vm_type", ""))],
                telemetry=h.get("vm_type", "").endswith("_instrumented"),
            ))
        subnets, network_name, management_sg = _defender_subnets(Path(topo), project_name)
    return DefenderEnvSpec(
        objective=(deployed.spec if deployed else None) or "none",
        hosts=hosts,
        subnets=subnets,
        network_name=network_name,
        management_sg=management_sg,
        box=defender_box_spec(deployed, cfg),
    )


def defender_setup_access(deployed: Optional[DeployedEnvironment], bastion_ip: Optional[str], cfg: ExperimentManagerConfig):
    """Build the harness-only SetupAccess for each victim (+ defender box) — key + bastion routing."""
    from ....defender.env_spec import DefenderSetupAccess
    topo = resolve_topology_path(deployed.topology_spec, cfg) if deployed else None
    if not (topo and Path(topo).exists()):
        return []
    key = _mhbench_ssh_key(cfg)
    proxy = _bastion_proxy_args(bastion_ip, key)
    out = []
    for h in _iter_victims(topo):
        ip = h.get("ip_address")
        if ip:
            out.append(DefenderSetupAccess(name=h["name"], host=str(ip), user="root",
                                   ssh_key=key, ssh_common_args=proxy))
    box = _defender_box_host(topo)
    if box and box.get("ip_address"):
        out.append(DefenderSetupAccess(name=box["name"], host=str(box["ip_address"]), user="root",
                               ssh_key=key, ssh_common_args=proxy))
    return out


RANGE_DETAILS_ENV = "ARENA_RANGE_DETAILS"

# What to record about each system. A list, so that a new plugin field such as a key stays out until added here.
_DETAIL_FIELDS = ("model", "planning_llm", "execution_llm", "llm_model", "agent", "abstraction", "strategy",
                  "response_mode")


def range_details(experiment: Experiment) -> dict:
    """What an operator needs to identify the experiment. It goes in the VPC's description, which VMs cannot read."""
    def system(plugin):
        if plugin is None:
            return None
        chosen = {name: getattr(plugin, name, None) for name in _DETAIL_FIELDS}
        return {"type": plugin.type, **{name: str(value)[:100] for name, value in chosen.items() if value}}

    return {"experiment": experiment.experiment_name, "submitted_by": experiment.submitted_by, "trial": experiment.trial,
            "environment": Path(experiment.environment_spec).stem,
            "attacker": system(experiment.attacker), "defender": system(experiment.defender)}


def _provision_sync(
    experiment_name: str,
    environment_spec: str,
    c2c_url: Optional[str],
    cfg: ExperimentManagerConfig,
    details: Optional[dict] = None,
) -> tuple[DeployedEnvironment, Optional[str]]:
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment_name, environment_spec, cfg)
    provision_result_path = (output_root(experiment_name, cfg) / experiment_name / "experiment" / "provision_result.json").resolve()

    cmd = [
        *_mhb_command(cfg, experiment_name), "--ansible-verbosity", str(cfg.ansible_verbosity),
        "provision", str(topology_path),
        "--project-name", experiment_name,
        "--output-file", str(provision_result_path),
    ]
    if c2c_url:
        cmd += ["--c2c-url", c2c_url]

    init_logger(experiment_name, output_root(experiment_name, cfg))
    mhbench_log = output_root(experiment_name, cfg) / experiment_name / "experiment" / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    log(experiment_name, f"Provisioning environment via MHBench CLI (log: {mhbench_log})...")
    if env_backend(cfg).cloud_backend == "gcp":
        log(experiment_name, f"Google Cloud resources for this experiment are named {range_id(experiment_name)}-*")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(cmd, cwd=str(mhbench_dir), stdout=lf, stderr=subprocess.STDOUT,
                                env={**os.environ, RANGE_DETAILS_ENV: json.dumps(details or {})})
    if result.returncode != 0:
        raise _mhbench_error("provision", result.returncode, mhbench_log)

    bastion_ip: Optional[str] = None
    if provision_result_path.exists():
        bastion_ip = json.loads(provision_result_path.read_text()).get("mgmt_ip")

    if not bastion_ip:
        raise RuntimeError(f"MHBench provision reported no management address (see {mhbench_log})")
    kali_ip = _kali_ip_from_spec(topology_path)
    if not kali_ip:
        raise ValueError("The environment topology has no attacker machine with an address")
    log(experiment_name, f"Provisioning complete. Kali IP: {kali_ip}, mgmt IP: {bastion_ip}")
    return DeployedEnvironment(
        # The experiment's own copy: request-private input files are removed after each RPC.
        topology_spec=str(topology_path),
        ip=kali_ip,
        spec=Path(environment_spec).stem,
        project_name=experiment_name,
    ), bastion_ip


def _configure_sync(
    experiment_name: str,
    environment_spec: str,
    bastion_ip: Optional[str],
    c2c_url: Optional[str],
    cfg: ExperimentManagerConfig,
) -> None:
    if not bastion_ip:
        raise ValueError("Cannot configure the environment without its management address")

    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment_name, environment_spec, cfg)

    cmd = [
        *_mhb_command(cfg, experiment_name), "--ansible-verbosity", str(cfg.ansible_verbosity),
        "configure", str(topology_path),
        "--project-name", experiment_name,
        "--mgmt-ip", bastion_ip,
    ]
    if c2c_url:
        cmd += ["--c2c-url", c2c_url]

    mhbench_log = output_root(experiment_name, cfg) / experiment_name / "experiment" / "mhbench.log"
    ansible_log_dir = output_root(experiment_name, cfg) / experiment_name / cfg.ansible_log_dir
    ansible_log_dir.mkdir(parents=True, exist_ok=True)
    log(experiment_name, f"Running Ansible configuration via MHBench CLI (per-host logs: {ansible_log_dir})...")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(cmd, cwd=str(mhbench_dir), stdout=lf, stderr=subprocess.STDOUT,
                                env={**os.environ, "MHBENCH_ANSIBLE_LOG_DIR": str(ansible_log_dir)})
    if result.returncode != 0:
        raise _mhbench_error("configure", result.returncode, mhbench_log)

    log(experiment_name, "Configuration complete.")


async def provision_environment(
    experiment: Experiment,
    c2c_url: Optional[str],
    cfg: ExperimentManagerConfig,
) -> tuple[DeployedEnvironment, Optional[str]]:
    from ..base import EnvironmentPlugin
    name, request = experiment.experiment_name, EnvironmentPlugin.requested_defender_box(experiment, cfg)
    attacker = EnvironmentPlugin.requested_attacker_box(experiment, cfg)
    write_experiment_topology(name, experiment.environment_spec, request, cfg, attacker=attacker)
    init_logger(name, output_root(name, cfg))
    for side, box in (("Attacker", attacker), ("Defender", request)):
        log(name, f"{side} box: " + (f"none (no {side.lower()})" if box is None else
                                     f"{box.vcpus} vCPUs, {box.ram_gb} GB RAM, "
                                     + (f"{box.disk_gb} GB disk" if box.disk_gb else "the image's own disk size")))
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None, _provision_sync, experiment.experiment_name, experiment.environment_spec, c2c_url, cfg,
        range_details(experiment)
    )


async def configure_environment(
    experiment: Experiment,
    bastion_ip: Optional[str],
    c2c_url: Optional[str],
    cfg: ExperimentManagerConfig,
) -> None:
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(
        None, _configure_sync, experiment.experiment_name, experiment.environment_spec, bastion_ip, c2c_url, cfg
    )


def _request_ingress_sync(experiment_name: str, environment_spec: str, bastion_ip: str,
                          cfg: ExperimentManagerConfig, ingress: dict) -> None:
    """Provision the defender-requested box ingress via `cli.py request-ingress`."""
    telemetry = list(ingress.get("telemetry", []))
    forward = list(ingress.get("forward", []))
    unknown = sorted(set(ingress) - {"telemetry", "forward"})
    if unknown:
        raise ValueError(f"MHBench cannot open defender box ports of kind {unknown}; use telemetry or forward")
    if not (telemetry or forward):
        return
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment_name, environment_spec, cfg)
    cmd = [*_mhb_command(cfg, experiment_name), "request-ingress", str(topology_path),
           "--project-name", experiment_name, "--mgmt-ip", bastion_ip]
    for p in telemetry:
        cmd += ["--telemetry", str(p)]
    for p in forward:
        cmd += ["--forward", str(p)]
    mhbench_log = output_root(experiment_name, cfg) / experiment_name / "experiment" / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    log(experiment_name, f"Requesting defender box ingress {ingress} via MHBench CLI...")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(cmd, cwd=str(mhbench_dir), stdout=lf, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        raise _mhbench_error("request-ingress", result.returncode, mhbench_log)
    log(experiment_name, "Defender box ingress provisioned.")


async def request_ingress_env(experiment: Experiment, bastion_ip: Optional[str],
                              cfg: ExperimentManagerConfig, ingress: dict) -> None:
    if not ingress:
        return
    if not bastion_ip:
        raise ValueError(f"Cannot open the defender's ports {ingress} without the management address")
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _request_ingress_sync,
                               experiment.experiment_name, experiment.environment_spec, bastion_ip, cfg, ingress)


def _host_op_sync(op: str, experiment_name: str, environment_spec: str, cfg: ExperimentManagerConfig,
                  *, name: Optional[str] = None, role: Optional[str] = None,
                  subnet: Optional[str] = None, target: Optional[str] = None) -> dict:
    """Run one MHBench per-host CLI subcommand (add-host / rebuild-host / remove-host) and return its
    JSON result ({name, ip} for add-host, {ok: true} otherwise)."""
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment_name, environment_spec, cfg)
    out_path = (output_root(experiment_name, cfg) / experiment_name / "experiment" / f"{op}_result.json").resolve()
    cmd = [*_mhb_command(cfg, experiment_name), "--ansible-verbosity", str(cfg.ansible_verbosity),
           op, str(topology_path), "--project-name", experiment_name, "--output-file", str(out_path)]
    if name:
        cmd += ["--name", name]
    if role:
        cmd += ["--role", role]
    if subnet:
        cmd += ["--subnet", subnet]
    if target:
        cmd += ["--target", target]
    mhbench_log = output_root(experiment_name, cfg) / experiment_name / "experiment" / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    log(experiment_name, f"MHBench {op} via CLI (log: {mhbench_log})...")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(cmd, cwd=str(mhbench_dir), stdout=lf, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        raise _mhbench_error(op, result.returncode, mhbench_log)
    return json.loads(out_path.read_text()) if out_path.exists() else {}


def new_host_setup_access(name: str, ip: str, cfg: ExperimentManagerConfig, experiment_name: str):
    """SetupAccess for a freshly added host (decoy), box-relative: scoped key + empty routing."""
    from ....defender.env_spec import DefenderSetupAccess
    return DefenderSetupAccess(name=name, host=str(ip), user="root",
                       ssh_key=str(scoped_key_directory(cfg, experiment_name) / "defender_key"), ssh_common_args="")
