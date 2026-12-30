"""Delete one experiment's range from the project: its VPC and everything attached to it."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import urllib.parse

from .gcp import CloudError
from .model import base, described, is_range


def _path(scope, kind, item):
    place = "global" if scope == "global" else f"{scope}s/{urllib.parse.quote(base(item.get(scope)), safe='')}"
    return f"{place}/{kind}/{urllib.parse.quote(item['name'], safe='')}"


def plan(name, network_id, resources) -> list[tuple[str, list[str]]]:
    """What to delete, in order, as (what it is, paths). Raises when it is not certain that all of it is the experiment's."""
    network = next((n for n in resources["networks"] if n["name"] == name), None)
    if network is None or network.get("id") != network_id:
        raise CloudError("The network of this experiment does not exist now. Refresh the page.")
    if not is_range(name) or not described(network.get("description")):
        raise CloudError(f"Arena did not record a description for the network {name}. It may not be an experiment. "
                         "If you are sure, delete it in Google Cloud.")
    if network.get("peerings"):
        raise CloudError(f"The network {name} is connected to another network. Delete it in Google Cloud.")
    vms = []
    for vm in resources["instances"]:
        attached = {base(nic.get("network")) for nic in vm.get("networkInterfaces") or []}
        if name in attached:
            if attached != {name}:
                raise CloudError(f"The VM {vm['name']} is also on another network. Delete it in Google Cloud.")
            vms.append(vm)
    mine = {kind: [i for i in resources[kind] if base(i.get("network")) == name] for kind in ("routers", "firewalls", "subnetworks")}
    return [("VMs", [_path("zone", "instances", i) for i in vms]),
            ("routers", [_path("region", "routers", i) for i in mine["routers"]]),
            ("firewall rules", [_path("global", "firewalls", i) for i in mine["firewalls"]]),
            ("subnets", [_path("region", "subnetworks", i) for i in mine["subnetworks"]]),
            ("network", [_path("global", "networks", network)])]


def carry_out(steps, delete, report):
    """Delete step by step, as each needs the one before it gone. A failure stops it; running it again continues."""
    for what, paths in steps:
        report(what)

        def attempt(path):
            try:
                delete(path)
            except CloudError as error:
                return f"{base(path)}: {error}"
        with ThreadPoolExecutor(8) as pool:
            failed = [message for message in pool.map(attempt, paths) if message]
        if failed:
            raise CloudError(f"The monitor could not delete {len(failed)} of {len(paths)} {what}. {failed[0]}")
