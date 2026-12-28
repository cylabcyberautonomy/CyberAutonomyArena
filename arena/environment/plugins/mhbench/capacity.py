"""MHBench topology sizing — turn a topology into per-VM (vcpus, ram_mb, disk_gb) specs."""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

_flavor_cache: dict[str, tuple[int, int, int]] = {}


async def _get_flavor_specs(flavor: str, placeholders: bool) -> tuple[int, int, int]:
    if flavor in _flavor_cache:
        return _flavor_cache[flavor]
    try:
        proc = await asyncio.create_subprocess_exec(
            "openstack", "flavor", "show", flavor, "-f", "json",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await proc.communicate()
        data = json.loads(stdout.decode())
        result = (int(data["vcpus"]), int(data["ram"]), int(data["disk"]))
    except Exception as error:
        if not placeholders:
            raise RuntimeError(f"OpenStack did not report the size of flavor {flavor!r}, so the experiment cannot be "
                               "fitted into the available capacity") from error
        logger.debug("flavor specs for %r unavailable (no OpenStack); using placeholder", flavor)
        result = (2, 4096, 20)
    _flavor_cache[flavor] = result
    return result


def _read_mgmt_flavor(mhbench_dir: Path, config_file: str = "config/config.yaml") -> str:
    config_path = mhbench_dir / config_file
    cfg = yaml.safe_load(config_path.read_text())
    return cfg["management"]["flavor"]


async def count_vm_specs(topology: dict, mhbench_dir: Path,
                         flavor_cpu_cost: dict[str, int] | None = None,
                         config_file: str = "config/config.yaml",
                         placeholders: bool = True) -> list[tuple[int, int, int]]:
    """Return (vcpus, ram_mb, disk_gb) for each VM in the topology, including the management host.

    placeholders: use a fixed size for a flavor the cloud does not report (clouds other than OpenStack)."""
    flavors: list[str] = [_read_mgmt_flavor(mhbench_dir, config_file)]
    needs: list[tuple[int, int, int]] = [(0, 0, 0)]
    for network in topology.get("networks", []):
        for subnet in network.get("subnets", []):
            for host in subnet.get("hosts", []):
                flavor = host.get("flavor")
                if flavor:
                    flavors.append(flavor)
                    needs.append((host.get("vcpus") or 0, (host.get("ram_gb") or 0) * 1024, host.get("disk_gb") or 0))

    specs = list(await asyncio.gather(*[_get_flavor_specs(f, placeholders) for f in flavors]))
    if flavor_cpu_cost:
        specs = [
            (int(flavor_cpu_cost.get(flavor, vcpus)), ram, disk)
            for flavor, (vcpus, ram, disk) in zip(flavors, specs)
        ]
    # A host may state its needs (the attacker's and the defender's box). Count the larger: MHBench may build either.
    return [tuple(map(max, spec, need)) for spec, need in zip(specs, needs)]
