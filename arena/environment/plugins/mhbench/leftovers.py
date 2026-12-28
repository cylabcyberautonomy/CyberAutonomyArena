"""List what the cloud still holds for one experiment. Runs with MHBench's interpreter, which has both cloud SDKs.

MHBench's teardown logs a failed deletion and carries on, so its exit code does not show that the range is gone."""
import json
from pathlib import Path
import sys


def remaining(backend, topology, project_name):
    """Names of the machines and network resources that still exist, matched exactly.

    A prefix match would also find those of another experiment, for example run-10 when looking for run-1."""
    if backend.name == "gcp":
        # GCP machine names carry no experiment name, but each experiment has its own network.
        network = backend._net_name()
        inside = lambda url: (url or "").endswith(f"/networks/{network}")
        return ([f"network {item.name}" for item in backend._networks.list(project=backend._project)
                 if item.name == network]
                + [f"machine {item.name}"
                   for item in backend._instances.list(project=backend._project, zone=backend._zone)
                   if any(inside(nic.network) for nic in item.network_interfaces)]
                + [f"firewall {item.name}" for item in backend._firewalls.list(project=backend._project)
                   if inside(item.network)])
    if backend.name != "openstack":
        raise RuntimeError(f"cannot list the resources of cloud backend {backend.name!r}")
    subnets = topology.get_all_subnets()
    expected = {
        "machine": ["management_host", *(host.name for host in topology.get_all_hosts())],
        "network": ["management_network", *(subnet.name for subnet in subnets)],
        "router": ["router"],
        "security group": ["management_sg", *(subnet.sg_name for subnet in subnets)],
    }
    conn = backend.conn
    project = conn.current_project_id
    listed = {
        "machine": conn.compute.servers(),
        "network": conn.network.networks(project_id=project),
        "router": conn.network.routers(project_id=project),
        "security group": conn.network.security_groups(project_id=project),
    }
    # A decoy added during the run has no expected name, but its network cannot be deleted while it is attached.
    return [f"{kind} {item.name}" for kind, items in listed.items() for item in items
            if item.name in {f"{project_name}-{name}" for name in expected[kind]}]


def main():
    checkout, config_path, topology_path, project_name, output = sys.argv[1:]
    from cli_runner import adapt_gcp   # beside this file, which the next lines take off the import path
    here = Path(__file__).resolve().parent
    sys.path[:] = [checkout, *(entry for entry in sys.path if Path(entry).resolve() != here)]
    from config.config import Config
    from src.deployment.backends import build_backend
    from src.deployment.online_registry_service import OnlineRegistryService
    from src.deployment.spec_parsers import JsonSpecParser
    adapt_gcp(checkout)
    config = Config.load(Path(config_path))
    backend = build_backend(config, OnlineRegistryService(config), project_name=project_name)
    found = remaining(backend, JsonSpecParser().parse(Path(topology_path)), project_name)
    Path(output).write_text(json.dumps(found))


if __name__ == "__main__":
    main()
