"""Derive the experiments, and what each is doing, from raw project contents. No I/O here.

The project is the only source, so an experiment is what MHBench leaves in it:

  * one deployment of an experiment is one lifetime of a VPC named "<range>-vpc"
  * the VPC's description says which experiment it is; without one, the range is named after it
  * a VM belongs to the VPC it is attached to
  * subnetworks and firewall rules give the topology and who may reach whom
  * audit entries give the history, including runs whose resources are gone

Anything on another network, such as an orchestration VM, is listed separately, never dropped.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re

VPC_SUFFIX = "-vpc"
NAME_LIMIT = 63                         # MHBench cuts longer names here, mid-word if need be
STALLED_AFTER = timedelta(minutes=30)   # an empty VPC without changes for this long is left over
BURST_GAP = timedelta(minutes=10)       # VMs created or deleted closer together than this belong together
EGRESS_RULE = "arena-egress-"           # Arena adds these rules to cut off the Internet just before the attack
SAME_ADDRESS = timedelta(hours=1)       # deployments from one address, no further apart than this, come from one VM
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
            "error": None, "instance_id": None, "subnet": None, "ip": None, "machine": None, "zone": None, "details": None, "scheduling": None, "accelerators": None, "request": None, "caller": None, "disks": None, "external": None})
        op["end"] = at
        op["actor"] = op["actor"] or (payload.get("authenticationInfo") or {}).get("principalEmail")
        op["caller"] = op["caller"] or (payload.get("requestMetadata") or {}).get("callerIp")
        if status.get("code"):
            op["error"] = status.get("message") or f"error {status['code']}"
        labels = (entry.get("resource") or {}).get("labels") or {}
        request = payload.get("request") or {}
        nic = (request.get("networkInterfaces") or [{}])[0]
        for key, value in {"instance_id": labels.get("instance_id"), "zone": labels.get("zone"),
                           "subnet": base(nic.get("subnetwork")), "ip": nic.get("networkIP"),
                           "machine": base(request.get("machineType")),
                           "disks": request.get("disks"), "external": nic.get("accessConfigs"),
                           "scheduling": request.get("scheduling"), "accelerators": request.get("guestAccelerators"),
                           "request": request if kind in ("subnetworks", "firewalls") and verb == "insert" else None,
                           "details": described(request.get("description"))}.items():
            op[key] = op[key] or value or None
    return list(grouped.values())


def is_orchestration(vm) -> bool:
    """Whether a VM runs Arena itself: by its role label, or by a part of its name, as many were made without the label."""
    return vm["role"] == "orchestration" or bool(re.search(r"(^|-)orch(estration|estrator)?(-|$)", vm["name"]))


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

    def new(name, start, actor=None, details=None, caller=None):
        run = {"network": name, "range": name.removesuffix(VPC_SUFFIX), "start": start, "end": None,
               "end_exact": True, "actor": actor, "caller": caller, "live": False}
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
            new(op["name"], op["start"], op["actor"], op["details"], op["caller"])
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


def _person(account) -> str | None:
    """The person behind a Google account, as Arena records submitters. None for a service account."""
    return None if not account or account.endswith(".gserviceaccount.com") else account.split("@", 1)[0]


def _sessions(ops, instances):
    """When each orchestration VM was up, and who created or started it: (start, end, person). None: not known."""
    found, up = [], {}
    begin, forever = datetime.min.replace(tzinfo=timezone.utc), datetime.max.replace(tzinfo=timezone.utc)
    for op in sorted((o for o in ops if o["kind"] == "instances" and not o["error"]), key=lambda o: o["end"]):
        if op["verb"] in ("insert", "start"):
            up.setdefault(op["name"], (op["start"], _person(op["actor"])))
        elif op["name"] in up:
            start, who = up.pop(op["name"])
            found.append((start, op["end"], who))
        elif op["verb"] == "stop":   # it was up since before the log that was read
            found.append((begin, op["end"], None))
    for raw in instances:
        vm = _vm(raw)
        if not is_orchestration(vm):
            continue
        if vm["name"] not in up and vm["status"] == "RUNNING":
            up[vm["name"]] = (vm["start"], None)
        elif vm["name"] in up and vm["status"] == "TERMINATED" and raw.get("lastStopTimestamp"):   # it shut itself down
            start, who = up.pop(vm["name"])
            found.append((start, max(start, when(raw["lastStopTimestamp"])), who))
    return found + [(start, forever, who) for start, who in up.values()]


def add_launchers(runs, machine_entries, instances):
    """Set `launched_by`: the person who deployed a run, as far as Google Cloud can tell.

    Whoever's own account created the VPC, or else whoever started the orchestration VM that did. The log does not
    name that VM, only its address. So a person is given only when every orchestration VM that it could have been was
    started by them.
    """
    sessions, batches, last = _sessions(operations(machine_entries), instances), [], {}
    for run in sorted((r for r in runs if r["start"]), key=lambda r: r["start"]):
        run["launched_by"] = _person(run["actor"])
        if run["launched_by"] or not run["actor"] or not run["caller"]:
            continue
        could = {s for s in sessions if s[0] <= run["start"] <= s[1]}
        batch = last.get(run["caller"])   # the same address soon after: the same VM
        if not batch or run["start"] - batch["at"] > SAME_ADDRESS or not batch["could"] & could:
            batch = last[run["caller"]] = {"could": could, "runs": []}
            batches.append(batch)
        batch["could"] = batch["could"] & could
        batch["runs"].append(run)
        batch["at"] = run["start"]
    for batch in batches:
        people = {who for _, _, who in batch["could"]}
        if len(people) == 1:
            for run in batch["runs"]:
                run["launched_by"] = next(iter(people))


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


def attached_disks(vms, disks) -> list[dict]:
    names = {(base(vm["zone"]), vm["name"]) for vm in vms}
    return [d for d in disks if any(tuple(u.split("/")[-3::2]) in names for u in d.get("users") or [])]


def _counts(network, resources, vms):
    """How many resources one VPC accounts for, by kind."""
    within = lambda kind: sum(base(item.get("network")) == network for item in resources[kind])
    return {"VMs": len(vms),
            "disks": len(attached_disks(vms, resources["disks"])),
            "external IPs": sum(bool(vm["external_ip"]) for vm in vms), "networks": 1, "subnets": within("subnetworks"),
            "firewall rules": within("firewalls"), "routers": within("routers")}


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
                   running=sum(vm["status"] == "RUNNING" for vm in mine),
                   resources=_counts(run["network"], resources, mine) if run["live"] else None)
    runs.sort(key=lambda r: r["start"] or r["end"], reverse=True)
    return {"runs": runs, "shared": sorted(({**vm, "orchestration": is_orchestration(vm)} for left in vms.values() for vm in left), key=lambda v: v["name"]),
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


def _as_created(ops, kind) -> list[dict]:
    """The subnets or firewall rules that a run created, in the form in which the API lists them."""
    made = {op["name"]: {"direction": "INGRESS", **op["request"], "name": op["name"], "allowed": op["request"].get("alloweds")}
            for op in ops if op["kind"] == kind and op["verb"] == "insert" and not op["error"] and op["request"]}
    return [r for r in made.values() if kind != "subnetworks" or r.get("ipCidrRange")]


def flows(subnets) -> list[dict]:
    """Which subnet, or address outside them, the ingress rules let into which other subnet."""
    found = []
    for subnet in subnets:
        for source in subnet["accepts_from"] or []:
            names = [source]
            try:
                addresses = ipaddress.ip_network(source, strict=False)   # not a subnet's name: a part of one, or several
                names = [s["name"] for s in subnets if s["cidr"] and addresses.overlaps(ipaddress.ip_network(s["cidr"]))] or [source]
            except (ValueError, TypeError):
                pass
            found += [(name, subnet["name"]) for name in names if name != subnet["name"]]
    return [{"from": a, "to": b} for a, b in sorted(set(found))]


def past_vms(run, ops, ranges) -> list[dict]:
    """The VMs that a run had and that are gone, in the form in which the API lists VMs, so that they can be priced."""
    changes: dict[str, list] = {}
    for op in ops:
        if op["kind"] == "instances" and not op["error"] and op["instance_id"]:
            changes.setdefault(op["instance_id"], []).append(op)
    result = []
    for op in ops:
        if (op["kind"] != "instances" or op["verb"] != "insert" or op["error"] or not (op["subnet"] or "").startswith(run["range"] + "-")
                or not owned(op, run, ranges) or not run["start"] <= op["start"] <= run["end"]):
            continue
        later = changes.get(op["instance_id"], [])
        gone = min([o["start"] for o in later if o["verb"] == "delete"] + [run["end"]])
        hours, since = 0.0, op["end"]   # `since`: when it began to run, or None while it is stopped
        for change in sorted((o for o in later if o["verb"] in ("stop", "start") and o["start"] < gone), key=lambda o: o["start"]):
            if change["verb"] == "stop" and since:
                hours, since = hours + max(0.0, (change["end"] - since).total_seconds() / 3600), None
            elif change["verb"] == "start" and not since:
                since = change["start"]
        if since:
            hours += max(0.0, (gone - since).total_seconds() / 3600)
        result.append({"name": op["name"], "status": "TERMINATED", "zone": op["zone"], "machineType": op["machine"],
                       "scheduling": op["scheduling"], "guestAccelerators": op["accelerators"], "disks": op["disks"] or [],
                       "creationTimestamp": op["end"].isoformat(), "deletionTimestamp": gone.isoformat(), "runningHours": hours,
                       "networkInterfaces": [{"network": run["network"], "accessConfigs": op["external"]}]})
    return result


def past_disks(vms, image_sizes) -> list[dict]:
    """The disks created with these past VMs, in the form in which the API lists disks. They were deleted with them."""
    return [{"name": vm["name"], "zone": vm["zone"], "type": params.get("diskType") or "pd-standard",   # Google's default
             "sizeGb": params.get("diskSizeGb") or image_sizes.get(params.get("sourceImage")),
             "creationTimestamp": vm["creationTimestamp"], "deletionTimestamp": vm["deletionTimestamp"],
             "users": [f"zones/{vm['zone']}/instances/{vm['name']}"]}
            for vm in vms for params in (disk.get("initializeParams") or {} for disk in vm["disks"])]


def _burst(ops) -> list[dict]:
    """The operations from the first one on, up to the first long pause."""
    burst = ops[:1]
    for op in ops[1:]:
        if op["start"] - max(o["end"] for o in burst) > BURST_GAP:
            break
        burst.append(op)
    return burst


def phases(run, ops) -> list[dict]:
    """What the run spent its time on, as far as its changes tell. [] when its deployment was not read.

    The attack leaves no trace of its own. Only a run with `runtime_egress` shows when it was about to begin.
    """
    done = [op for op in ops if not op["error"]]
    created = _burst([op for op in done if op["kind"] == "instances" and op["verb"] == "insert"])
    if not run["start"] or not created:
        return []
    marks = [("Start up", run["start"])]
    if run["state"] != "Deploying":
        up = max(op["end"] for op in created)
        marks.append(("Up", up))
        sealed = [op["end"] for op in done if op["kind"] == "firewalls" and op["verb"] == "insert"
                  and op["name"].startswith(EGRESS_RULE) and op["end"] >= up]
        if sealed:
            marks[-1:] = [("Set up", up), ("Attack onwards", min(sealed))]
        if run["state"] not in ("Up", "Stopped"):
            last = max(op["start"] for op in done if op["kind"] == "instances" and op["verb"] == "insert")
            removed = [op for op in done if op["kind"] == "instances" and op["verb"] == "delete" and op["start"] >= last]
            # The last burst of deletions: a host removed during the run is not its end.
            first = None
            for op in reversed(removed):
                if first and first - op["end"] > BURST_GAP:
                    break
                first = op["start"]
            if first and first >= marks[-1][1]:
                marks.append(("Shut down", first))
    ends = [start for _, start in marks[1:]] + [run["end"]]
    return [{"name": name, "start": start, "end": end} for (name, start), end in zip(marks, ends)]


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
    if run["live"]:
        subnets = _subnets(run, resources["subnetworks"], resources["firewalls"])
    else:
        rules = _as_created(ops, "firewalls")
        subnets = _subnets(run, _as_created(ops, "subnetworks"), rules)
        if not rules:   # not read, which is not the same as none
            subnets = [{**s, "accepts_from": None} for s in subnets]
    known = {s["key"] for s in subnets}
    for vm in vms.values():
        key = vm["subnet"] or ""
        if key not in known:
            short = _short(key, run) if key else "unknown subnet"
            subnets.append({"key": key, "name": short, "cidr": None, "role": _role(short), "accepts_from": None})
            known.add(key)
    order = {"attacker": 0, "target": 1, "defender": 2, "management": 3}
    return {"flows": flows(subnets), "subnets": sorted(subnets, key=lambda s: (order[s["role"]], s["name"])),
            "vms": sorted(vms.values(), key=lambda v: v["name"]), "phases": phases(run, ops),
            "events": [{k: op[k] for k in ("start", "end", "kind", "verb", "name", "actor", "error")}
                       for op in ops if op["kind"] != "subnetworks"]}
