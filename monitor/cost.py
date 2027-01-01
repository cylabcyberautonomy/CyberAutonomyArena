"""Estimate what experiments cost from Google's public list prices. No I/O here.

VMs (vCPU and memory), their external IPs and their disks are priced, for as long as each has existed. Whatever of
these cannot be priced is named in `unpriced`, never counted as free without saying so.
"""
from __future__ import annotations

from datetime import datetime
import json
import os
import re

from .model import attached_disks, base, is_range, when

HOURS_PER_MONTH = 730                   # how Google converts monthly disk prices
SHARED_CORES = {"e2-micro": 0.25, "e2-small": 0.5, "e2-medium": 1.0}   # vCPUs billed; the API reports 2 for each
DISKS = {"pd-standard": "Storage PD Capacity", "pd-balanced": "Balanced PD Capacity", "pd-ssd": "SSD backed PD Capacity"}
_MACHINE = re.compile(r"(?:Spot )?(?:Preemptible )?(\w+)(?: Predefined| AMD| Arm)? Instance (Core|Ram) running in ", re.I)
_DISK = re.compile(rf"({'|'.join(DISKS.values())})(?: in .+)?")
_ADDRESS = re.compile(r"External IP Charge on a (Standard|Spot Preemptible) VM", re.I)
_UNITS = {"ip": "h", "core": "h", "ram": "GiBy.h", "disk": "GiBy.mo"}


def _rate(sku, unit):
    """The latest price in the last tier, so a free allowance shared by the whole project is not assumed."""
    expression = sku["pricingInfo"][-1]["pricingExpression"]
    if expression.get("usageUnit") != unit:
        return None
    price = expression["tieredRates"][-1]["unitPrice"]
    return int(price.get("units") or 0) + (price.get("nanos") or 0) / 1e9


def price_list(skus) -> dict:
    """{(kind, name, spot, region): USD per unit}. A key that matches two different prices is None."""
    prices: dict = {}
    for sku in skus:
        usage, text = (sku.get("category") or {}).get("usageType"), sku.get("description") or ""
        if usage not in ("OnDemand", "Preemptible") or not sku.get("pricingInfo"):
            continue
        if machine := _MACHINE.match(text):
            kind, name = machine[2].lower(), machine[1].lower()
        elif disk := _DISK.fullmatch(text):
            kind, name = "disk", disk[1]
        elif address := _ADDRESS.fullmatch(text):
            kind, name = "ip", address[1].split()[0].lower()
        else:
            continue
        rate = _rate(sku, _UNITS[kind])
        if rate is None:
            continue
        for region in sku.get("serviceRegions") or []:
            key = (kind, name, usage == "Preemptible", region)
            prices[key] = rate if prices.get(key, rate) == rate else None
    return prices


def save_prices(path, prices, read_at):
    """Keep the prices for the next start. They are public, and a new download is large and limited."""
    path.parent.mkdir(parents=True, exist_ok=True)
    draft = path.with_name(f"{path.name}.{os.getpid()}")
    draft.write_text(json.dumps({"read_at": read_at.isoformat(), "prices": [[*key, rate] for key, rate in prices.items()]}))
    draft.replace(path)   # never a half-written file


def load_prices(path) -> tuple[dict, datetime | None]:
    """The prices of an earlier start and when they were read. Without a usable file, none."""
    try:
        saved = json.loads(path.read_text())
        prices = {(str(kind), str(name), bool(spot), str(region)): None if rate is None else float(rate)
                  for kind, name, spot, region, rate in saved["prices"]}
        read_at = datetime.fromisoformat(saved["read_at"])
        return (prices, read_at) if prices and read_at.tzinfo else ({}, None)
    except (OSError, ValueError, TypeError, KeyError):
        return {}, None


def _hours(start, end):
    return max(0.0, (end - start).total_seconds() / 3600) if start and end else 0.0


def _region(resource):
    return base(resource["zone"]).rsplit("-", 1)[0] if resource.get("zone") else base(resource.get("region"))


def _is_spot(vm):
    scheduling = vm.get("scheduling") or {}
    return bool(scheduling.get("preemptible")) or scheduling.get("provisioningModel") == "SPOT"


def _addresses(vm):
    """How many external IPs the VM has while it runs. They are released when it stops."""
    return sum(bool(nic.get("accessConfigs")) for nic in vm.get("networkInterfaces") or [])


def _vm_rate(vm, types, prices):
    """USD per hour while the VM runs, or None when it cannot be priced."""
    machine = base(vm.get("machineType"))
    size, family = types.get((base(vm.get("zone")), machine)), machine.split("-")[0]
    if not size or vm.get("guestAccelerators") or ("-custom-" in machine and family != "e2"):
        return None
    cpus = SHARED_CORES.get(machine) if size.get("isSharedCpu") else size["guestCpus"]
    spot = _is_spot(vm)
    core, ram = (prices.get((kind, family, spot, _region(vm))) for kind in ("core", "ram"))
    return None if None in (cpus, core, ram) else cpus * core + size["memoryMb"] / 1024 * ram


def _vm_hours(vm, now):
    """Hours billed. The API keeps only the last stop and start, so earlier stops count as running."""
    if "runningHours" in vm:   # from the audit log, which has every stop and start
        return vm["runningHours"]
    created, started, stopped = (when(vm.get(k)) for k in ("creationTimestamp", "lastStartTimestamp", "lastStopTimestamp"))
    if vm.get("status") == "TERMINATED":
        return _hours(created, stopped or now)
    paused = _hours(stopped, started) if stopped and started and started > stopped else 0.0
    return max(0.0, _hours(created, now) - paused)


def estimate(network, resources, types, prices, now) -> dict:
    """The cost of what is in one VPC now. `so_far` is None when its VMs are gone, and their cost with them."""
    vms = [i for i in resources["instances"] if base(((i.get("networkInterfaces") or [{}])[0]).get("network")) == network]
    so_far, per_hour, unpriced = 0.0, 0.0, set()
    for vm in vms:
        rate = _vm_rate(vm, types, prices)
        if rate is None or vm.get("status") in ("SUSPENDING", "SUSPENDED"):
            unpriced.add(f"{vm.get('status', '').lower()} VM" if rate is not None else f"VM type {base(vm.get('machineType'))}")
            continue
        if addresses := _addresses(vm):
            each = prices.get(("ip", "spot" if _is_spot(vm) else "standard", False, "global"))
            if each is None:
                unpriced.add("external IP")
            rate += addresses * (each or 0)
        so_far += rate * _vm_hours(vm, now)
        per_hour += rate if vm.get("status") in ("RUNNING", "STOPPING") else 0
    for disk in attached_disks(vms, resources["disks"]):
        kind = base(disk.get("type"))
        monthly = prices.get(("disk", DISKS.get(kind), False, _region(disk)))
        if monthly is None or not disk.get("zone"):   # a regional disk costs more
            unpriced.add(f"disk type {kind}")
            continue
        if not disk["sizeGb"]:   # it had the size of an image that no longer exists
            unpriced.add("disk of unknown size")
            continue
        rate, gone = monthly * int(disk["sizeGb"]) / HOURS_PER_MONTH, when(disk.get("deletionTimestamp"))
        so_far += rate * _hours(when(disk.get("creationTimestamp")), gone or now)
        per_hour += 0 if gone else rate
    return {"so_far": so_far if vms else None, "per_hour": per_hour, "unpriced": sorted(unpriced)}


def machine_types(resources) -> set[tuple[str, str]]:
    """The (zone, machine type) pairs that experiments use."""
    return {(base(i.get("zone")), base(i.get("machineType"))) for i in resources["instances"]
            if is_range(base(((i.get("networkInterfaces") or [{}])[0]).get("network")))}
