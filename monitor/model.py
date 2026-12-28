"""Derive the experiments, and what each is doing, from raw project contents. No I/O here.

The project is the only source, so an experiment is what MHBench leaves in it:

  * one deployment of an experiment is one lifetime of a VPC named "<range>-vpc"
  * the VPC's description says which experiment it is; without one, the range is named after it
  * a VM belongs to the VPC it is attached to
  * subnetworks and firewall rules give the topology and who may reach whom
  * audit entries give the history, including runs whose resources are gone

Anything on another network, such as an orchestration VM, is reported as shared, never dropped.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re

VPC_SUFFIX = "-vpc"
NAME_LIMIT = 63                         # MHBench cuts longer names here, mid-word if need be
STALLED_AFTER = timedelta(minutes=30)   # an empty VPC without changes for this long is left over
SETTLED_AFTER = timedelta(minutes=2)    # a VM created this long ago that is not there was deleted


def base(url) -> str:
    return str(url or "").rsplit("/", 1)[-1]


def when(value) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc) if value else None


def is_range(network: str) -> bool:
    return network.endswith(VPC_SUFFIX) or len(network) == NAME_LIMIT


def group(experiment: str) -> str:
    """'sweep-a-w0-a64d462b74' -> 'sweep-a-w0': runs that differ only in a generated ID share a row."""
    return re.sub(r"-(?=[0-9a-f]*\d)[0-9a-f]{8,}$", "", experiment)


def described(description) -> dict:
    """The details Arena records in a VPC's description, or {} when it has none."""
    try:
        details = json.loads(description or "")["arena"]
        return details if isinstance(details.get("experiment"), str) else {}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}


def operations(entries) -> list[dict]:
    """One record per cloud operation. The API logs a first and a last entry for each."""
    grouped: dict[str, dict] = {}
    for entry in sorted(entries, key=lambda e: when(e["timestamp"])):
        payload = entry.get("protoPayload") or {}
        status = payload.get("status") or {}
        operation = (entry.get("operation") or {}).get("id")
        if not operation and not status.get("code"):
            continue   # a duplicate record of a delete
        _, kind, verb = ("." + str(payload.get("methodName"))).rsplit(".", 2)
        at = when(entry["timestamp"])
        op = grouped.setdefault(operation or entry.get("insertId"), {
            "kind": kind, "verb": verb, "name": base(payload.get("resourceName")), "start": at, "actor": None,
            "error": None, "instance_id": None, "subnet": None, "ip": None, "machine": None, "zone": None, "details": None})
        op["end"] = at
        op["actor"] = op["actor"] or (payload.get("authenticationInfo") or {}).get("principalEmail")
        if status.get("code"):
            op["error"] = status.get("message") or f"error {status['code']}"
        labels = (entry.get("resource") or {}).get("labels") or {}
        request = payload.get("request") or {}
        nic = (request.get("networkInterfaces") or [{}])[0]
        for key, value in {"instance_id": labels.get("instance_id"), "zone": labels.get("zone"),
                           "subnet": base(nic.get("subnetwork")), "ip": nic.get("networkIP"),
                           "machine": base(request.get("machineType")),
                           "details": described(request.get("description"))}.items():
            op[key] = op[key] or value or None
    return list(grouped.values())


def _vm(instance):
    nic = (instance.get("networkInterfaces") or [{}])[0]
    return {"id": str(instance["id"]), "name": instance["name"], "status": instance.get("status"),
            "zone": base(instance.get("zone")), "machine": base(instance.get("machineType")),
            "ip": nic.get("networkIP"),
            "external_ip": next((a["natIP"] for a in nic.get("accessConfigs") or [] if a.get("natIP")), None),
            "network": base(nic.get("network")), "subnet": base(nic.get("subnetwork")),
            "role": (instance.get("labels") or {}).get("arena-role"),
            "start": when(instance.get("creationTimestamp")), "live": True}


def _runs(ops, networks):
    """VPC lifetimes, oldest first. A VPC that exists now always has an open run."""
    runs: dict[str, list[dict]] = {}

    def describe(run, details):
        experiment = details.get("experiment") or run["range"]
        run.update(experiment=experiment, group=group(experiment), details=details)

    def new(name, start, actor=None, details=None):
        run = {"network": name, "range": name.removesuffix(VPC_SUFFIX), "start": start, "end": None,
               "end_exact": True, "actor": actor, "live": False}
        describe(run, details or {})
        earlier = runs.setdefault(name, [])
        if earlier and earlier[-1]["end"] is None:   # its deletion was not logged
            earlier[-1].update(end=start, end_exact=False)
        earlier.append(run)
        return run

    for op in sorted(ops, key=lambda o: o["start"]):
        if op["kind"] != "networks" or not is_range(op["name"]) or op["error"]:
            continue
        latest = runs.get(op["name"], [None])[-1]
        if op["verb"] == "insert":
            new(op["name"], op["start"], op["actor"], op["details"])
        elif latest and latest["end"] is None:
            latest["end"] = op["end"]
        elif latest is None:   # created before the history read so far
            new(op["name"], None)["end"] = op["end"]
    for network in networks:
        name, created = network["name"], when(network.get("creationTimestamp"))
        if is_range(name):
            latest = runs.get(name, [None])[-1]
            if latest is None or (latest["end"] and created >= latest["end"]):
                latest = new(name, created)
            # A deletion that has begun is logged before the VPC is gone.
            latest.update(live=True, end=None, start=latest["start"] or created)
            describe(latest, described(network.get("description")) or latest["details"])
    result = [run for lifetimes in runs.values() for run in lifetimes]
    for run in result:
        if run["end"] is None and not run["live"]:
            run.update(end=run["start"], end_exact=False)
        run["id"] = f"{run['network']}@{int(run['start'].timestamp()) if run['start'] else 0}"
    return result


def owned(op, run, ranges) -> bool:
    """Whether a named operation is this run's, not that of a run whose name merely begins the same."""
    label = op["subnet"] or op["name"]
    return not any(len(other) > len(run["range"]) and label.startswith(other + "-") for other in ranges)


def _state(run, vms, recent, had_vms, now):
    if not run["live"]:
        return "Ended"
    if not vms:
        if had_vms and now - had_vms <= STALLED_AFTER:   # VM deletions do not name the experiment
            return "Tearing down"
        mine = [op for op in recent if (op["subnet"] or op["name"]).startswith(run["range"])]
        if not mine and now - run["start"] > STALLED_AFTER:
            return "Left over"
        removed = any(op["verb"] == "delete" or (op["kind"] == "instances" and now - op["end"] > SETTLED_AFTER)
                      for op in mine if not op["error"])
        return "Tearing down" if removed else "Deploying"
    statuses = {vm["status"] for vm in vms}
    if statuses & {"PROVISIONING", "STAGING"}:
        return "Deploying"
    if "STOPPING" in statuses:
        return "Tearing down"
    return "Up" if statuses == {"RUNNING"} else "Stopped"


def empty_networks(resources) -> list[str]:
    """Experiment VPCs without VMs. Only their recent changes tell deploying from left over."""
    used = {_vm(i)["network"] for i in resources["instances"]}
    return [n["name"] for n in resources["networks"] if is_range(n["name"]) and n["name"] not in used]


def build(resources, entries, recent=(), had_vms=None, now=None):
    """Every run, briefly.

    `recent` holds the last STALLED_AFTER of changes to the empty VPCs, and `had_vms` when each VPC
    was last seen with VMs.
    """
    now = now or datetime.now(timezone.utc)
    runs, recent = _runs(operations(entries), resources["networks"]), operations(recent)
    vms: dict[str, list] = {}
    for vm in map(_vm, resources["instances"]):
        vms.setdefault(vm["network"], []).append(vm)
    for run in runs:
        mine = vms.pop(run["network"], []) if run["live"] else []
        run.update(state=_state(run, mine, recent, (had_vms or {}).get(run["network"]), now), vms=len(mine),
                   running=sum(vm["status"] == "RUNNING" for vm in mine))
    runs.sort(key=lambda r: r["start"] or r["end"], reverse=True)
    return {"runs": runs, "shared": sorted((vm for left in vms.values() for vm in left), key=lambda v: v["name"]),
            "loose_disks": [{"name": d["name"], "zone": base(d.get("zone")), "size_gb": d.get("sizeGb")}
                            for d in resources["disks"] if not d.get("users")]}


def _short(name, run):
    """'<range>-ring-subnet-subnet' -> 'ring', also when the name was cut at the limit."""
    if len(name) >= NAME_LIMIT - 1:
        name = re.sub(r"-(s|su|sub|subn|subne)$", "", name)
    name = name.removeprefix(run["range"] + "-")
    while name.endswith("-subnet"):
        name = name.removesuffix("-subnet")
    return name


def _role(short):
    return short if short in ("attacker", "defender", "management") else "target"


def _subnets(run, subnetworks, firewalls):
    """Each subnet with the sources its ingress rules admit."""
    mine = [s for s in subnetworks if base(s.get("network")) == run["network"]]
    names = {s["ipCidrRange"]: _short(s["name"], run) for s in mine}
    result = []
    for subnet in mine:
        def tagged(tag):   # MHBench names a subnet after the tag its VMs carry
            return (tag + "-subnet")[:NAME_LIMIT].rstrip("-") == subnet["name"]
        sources = set()
        for rule in firewalls:
            if (base(rule.get("network")) == run["network"] and rule.get("direction") == "INGRESS"
                    and rule.get("allowed") and not rule.get("disabled")
                    and (not rule.get("targetTags") or any(map(tagged, rule["targetTags"])))):
                sources |= {"internet" if r == "0.0.0.0/0" else names.get(r, r)
                            for r in rule.get("sourceRanges") or []}
        short = _short(subnet["name"], run)
        result.append({"key": subnet["name"], "name": short, "cidr": subnet["ipCidrRange"],
                       "role": _role(short), "accepts_from": sorted(sources - {short})})
    return result


def detail(run, resources, entries, ranges):
    """One run's topology, hosts and events. `entries` are its own changes."""
    ops = sorted((op for op in operations(entries) if owned(op, run, ranges)), key=lambda o: o["start"])
    vms = {}
    if run["live"]:
        vms = {vm["id"]: vm for vm in map(_vm, resources["instances"]) if vm["network"] == run["network"]}
    for op in ops:
        if op["kind"] == "instances" and op["instance_id"] and not op["error"]:
            vms.setdefault(op["instance_id"], {
                "id": op["instance_id"], "name": op["name"], "status": "DELETED", "zone": op["zone"],
                "machine": op["machine"], "ip": op["ip"], "external_ip": None, "subnet": op["subnet"],
                "start": op["start"], "live": False})
    subnets = _subnets(run, resources["subnetworks"], resources["firewalls"]) if run["live"] else []
    known = {s["key"] for s in subnets}
    for vm in vms.values():
        key = vm["subnet"] or ""
        if key not in known:
            short = _short(key, run) if key else "unknown subnet"
            subnets.append({"key": key, "name": short, "cidr": None, "role": _role(short), "accepts_from": None})
            known.add(key)
    order = {"attacker": 0, "target": 1, "defender": 2, "management": 3}
    return {"subnets": sorted(subnets, key=lambda s: (order[s["role"]], s["name"])),
            "vms": sorted(vms.values(), key=lambda v: v["name"]),
            "events": [{k: op[k] for k in ("start", "end", "kind", "verb", "name", "actor", "error")} for op in ops]}
