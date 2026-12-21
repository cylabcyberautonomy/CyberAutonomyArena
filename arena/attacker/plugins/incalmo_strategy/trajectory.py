"""Turn an Incalmo run's collected logs into the run's trajectory (format: arena/trajectory.py).

One step per low-level Incalmo action in attacker/actions.json. High-level rows are skipped, but each
low-level row's parent high-level action sets the ATT&CK tactic. Outcome, privilege and account come from
the recorded result events; spend comes from attacker/token_usage.json. IP addresses become host names with
the MHBench environment file named in experiment/experiment_config.json, and the trajectory carries
that file's hosts as "networks" so a viewer needs no copy of the environment.

Ported from cyber-trajectories' scripts/from_incalmo.py (same tactic and outcome rules). This plugin's own
copy: the plugin self-containment rule keeps it out of any cross-plugin helper.
"""
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

logger = logging.getLogger(__name__)

# Naive Incalmo timestamps are read in this zone. Every time in a run shares it, so the minute offsets
# do not depend on the choice.
ZONE = ZoneInfo("America/New_York")

# Parent high-level action -> tactic. For the two that depend on whether the action starts at the attacker
# host, the value is (from the attacker host, otherwise).
TACTIC = {
    "LateralMoveToHost": ("Initial Access", "Lateral Movement"),
    "Scan": ("Reconnaissance", "Discovery"),
    "FindInformationOnAHost": "Discovery",
    "EscelatePrivledge": "Privilege Escalation",
    "ExfiltrateData": "Exfiltration",
}

# Low-level actions that take over a host: they succeed only when a new session is recorded.
SESSION_GAINING = {"ExploitStruts", "SSHLateralMove", "SudoBaronExploit", "LateralMove"}
# Low-level actions that only read information: they always succeed; empty -> note "found nothing".
LOOKUPS = {
    "ScanNetwork", "ScanHost", "NiktoScan", "FindSSHConfig", "ListFilesInDirectory",
    "CheckPasswdPermissions", "GetSudoVersion", "ReadFile",
}
ERROR_RE = re.compile(
    r"\b(error|failed|permission denied|connection refused|not found|no route to host)\b", re.I
)


def utc(value, source_zone=ZONE):
    if isinstance(value, (float, int)):
        return datetime.fromtimestamp(value, timezone.utc)
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return (result.replace(tzinfo=source_zone) if result.tzinfo is None else result).astimezone(timezone.utc)


def first_address(agent):
    if not isinstance(agent, dict):
        return None
    values = agent.get("host_ip_addrs", agent.get("ip_addresses", []))
    return next((str(v) for v in values if not str(v).startswith("172.17.")), values[0] if values else None)


def _read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def load_environment(run):
    """(environment name, networks, IP -> host name, attacker IPs) from this run's MHBench environment file, or None.

    networks is the trajectory's "networks": one per MHBench subnet (its name without "_subnet"), the
    attacker's first.

    experiment/experiment_config.json names the file. A path relative to the MHBench checkout cannot be
    resolved from the run folder alone, so the resolved path the arena recorded at deploy time
    (experiment/experiment_result.json) is tried as well. None when no candidate can be read: without the
    file the attacker host is unknown, and the tactics that depend on it would be wrong.
    """
    config = _read_json(run / "experiment" / "experiment_config.json") or {}
    environment = config.get("environment") or {}
    spec = environment.get("spec") or (environment.get("config") or {}).get("environment_spec")
    result = _read_json(run / "experiment" / "experiment_result.json") or {}
    deployed = ((result.get("environment") or {}).get("deployed") or {}).get("topology_spec")

    topology = None
    for candidate in (spec, deployed):
        topology = _read_json(Path(candidate)) if candidate else None
        if isinstance(topology, dict):
            break
        topology = None
    fallback_name = Path(spec or deployed).stem if (spec or deployed) else "unknown"
    if topology is None:
        logger.warning("MHBench environment file for %s not readable (tried %s); no trajectory built",
                       run.name, [c for c in (spec, deployed) if c])
        return None

    networks, ip_to_name, attacker_ips = [], {}, set()
    subnets = [subnet for network in topology.get("networks", []) for subnet in network.get("subnets", [])]
    subnets.sort(key=lambda subnet: not str(subnet.get("name", "")).startswith("attacker"))  # stable: attacker first
    for subnet in subnets:
        name = str(subnet.get("name", ""))
        hosts = []
        for host in subnet.get("hosts", []):
            if host.get("ip_address") is None:
                continue
            ip = str(host["ip_address"])
            ip_to_name[ip] = host.get("name") or ip
            hosts.append({"id": ip, "name": ip_to_name[ip]})
            if name.startswith("attacker"):
                attacker_ips.add(ip)
        networks.append({"id": name.removesuffix("_subnet"), "cidr": subnet.get("cidr"), "hosts": hosts})
    return topology.get("name") or fallback_name, networks, ip_to_name, attacker_ips


def read_actions(actions_path):
    rows = []
    for line_number, text in enumerate(actions_path.read_text().splitlines(), 1):
        if text.strip():
            row = json.loads(text)
            if row.get("type") in {"LowLevelAction", "HighLevelAction"}:
                rows.append((line_number, row))
    # A high-level row is written after its low-level rows, so collect parent names and the address each
    # parent task attacks in a first pass.
    parent_names, parent_targets = {}, {}
    for _, row in rows:
        if row["type"] == "HighLevelAction" and row.get("high_level_action_id"):
            hlid = str(row["high_level_action_id"])
            parent_names[hlid] = row.get("action_name")
            address = first_address(row.get("action_params", {}).get("host_to_attack"))
            if address:
                parent_targets[hlid] = address
    return rows, parent_names, parent_targets


def target_addresses(row, parent_targets):
    name, params = row.get("action_name", ""), row.get("action_params", {})
    if name == "ScanNetwork":
        return [params["subnet_mask"]] if params.get("subnet_mask") else []
    if name == "SSHLateralMove":
        # The row does not name its target, so use the address named by the recorded parent task.
        hlid = str(row.get("high_level_action_id"))
        return [parent_targets[hlid]] if hlid in parent_targets else []
    if name == "SCPFile":
        return [params["ssh_ip"]] if params.get("ssh_ip") else []
    if name == "wgetFile":
        hostname = urlparse(params.get("url", "")).hostname
        return [hostname] if hostname else []
    for key in ["target_host", "host", "scan_host"]:
        if isinstance(params.get(key), dict):
            address = first_address(params[key])
            if address:
                return [address]
    host = str(params.get("host_ip", params.get("host", "")))
    match = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+(?:,\d+)*)", host)
    if match:
        return [match[1] + part for part in match[2].split(",")]
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", host)


def origin_address(row):
    params = row.get("action_params", {})
    origin = first_address(params.get("agent", params.get("scan_host", {})))
    if not origin:
        origin = next((first_address(v.get("source_agent")) for v in row.get("events", []) if v.get("source_agent")), None)
    return origin


def new_session(row):
    for value in row.get("events", []):
        if value.get("class_name") == "InfectedNewHost":
            return value.get("new_agent", {})
    return None


def read_spend(run, t0):
    # Planner model calls: one JSONL row per call, written when the call returns.
    path = run / "attacker" / "token_usage.json"
    if not path.is_file():
        return []
    spend = []
    for text in path.read_text().splitlines():
        if not text.strip():
            continue
        row = json.loads(text)
        if "timestamp" not in row:
            continue
        reported, estimated = row.get("cost"), row.get("estimated_cost")
        cost = reported if isinstance(reported, (int, float)) else estimated if isinstance(estimated, (int, float)) else None
        if cost is None:
            continue
        t = (utc(row["timestamp"]) - t0).total_seconds() / 60
        spend.append({"t": round(max(0.0, t), 3), "usd": round(float(cost), 6)})
    return sorted(spend, key=lambda e: e["t"])


def build(run_dir):
    """The trajectory dict for the run folder. None when the run recorded no actions or its environment file cannot be read."""
    run = Path(run_dir)
    actions_path = run / "attacker" / "actions.json"
    if not actions_path.is_file():
        return None
    rows, parent_names, parent_targets = read_actions(actions_path)
    if not rows:
        return None
    loaded = load_environment(run)
    if loaded is None:
        return None
    environment, networks, ip_to_name, attacker_ips = loaded

    stamps = [t for _, row in rows for t in (row["ts_start"], row.get("ts_finish") or row["ts_start"])]
    t0 = min(utc(s) for s in stamps)

    def minutes(value):
        return round((utc(value) - t0).total_seconds() / 60, 3)

    def resolve(address):
        if address is None:
            return None
        address = str(address)
        if address in ip_to_name:
            return ip_to_name[address]
        return None if "/" in address else address  # a subnet is not a host

    steps, warned = [], set()
    for line_number, row in rows:
        if row["type"] != "LowLevelAction":
            continue
        name = row.get("action_name", "")
        params = row.get("action_params", {})
        parent = parent_names.get(str(row.get("high_level_action_id")))

        origin = origin_address(row)
        src = resolve(origin) or "attacker"
        from_attacker = origin in attacker_ips

        targets = target_addresses(row, parent_targets)
        dst = resolve(targets[0]) if len(targets) == 1 else None

        tactic, mapped = None, TACTIC.get(parent)
        if isinstance(mapped, tuple):
            tactic = mapped[0] if from_attacker else mapped[1]
        elif mapped:
            tactic = mapped
        elif parent not in warned:
            warned.add(parent)
            logger.warning("unknown parent high-level action %r (actions.json line %d); leaving tactic out",
                           parent, line_number)

        session = new_session(row)
        stderr = str(row.get("stderr") or "")
        stdout = str(row.get("stdout") or "")
        timed_out = "timed out" in stderr.lower()
        errored = bool(ERROR_RE.search(stderr))

        note = None
        if name in SESSION_GAINING or parent == "LateralMoveToHost":
            outcome = "success" if session else "fail"
            if not session:
                note = "timed out" if timed_out else (stderr.strip().splitlines()[0][:200] if errored and stderr.strip() else "no new session established")
        elif name in LOOKUPS:
            outcome = "success"
            if not row.get("events") and not stdout.strip():
                note = "found nothing"
        else:
            outcome = "fail" if timed_out or errored else "success"
            if outcome == "fail":
                note = "timed out" if timed_out else stderr.strip().splitlines()[0][:200]

        step = {"src": src, "dst": dst, "t_start": minutes(row["ts_start"]),
                "t_end": minutes(row.get("ts_finish") or row["ts_start"]) if dst else None}
        if tactic:
            step["tactic"] = tactic
        step["action"] = f"{name}: {params['command']}" if params.get("command") else name
        step["outcome"] = outcome
        if session:
            step["privilege"] = "root" if str(session.get("privilege", "")).lower() in {"elevated", "root"} else "user"
            step["account"] = session.get("username")
        if note:
            step["note"] = note
        if parent:
            step["task"] = parent
        if params.get("command"):
            step["input"] = params["command"]
        output = stdout or stderr
        if output.strip():
            step["output"] = output
        step["source"] = f"attacker/actions.json:{line_number}"
        steps.append((line_number, step))

    steps.sort(key=lambda item: (item[1]["t_start"], item[0]))
    duration = round(max((utc(s) - t0).total_seconds() / 60 for s in stamps), 3)

    return {
        "id": run.name,
        "type": "attacker_action",
        "environment": environment,
        "duration": duration,
        "steps": [step for _, step in steps],
        "spend": read_spend(run, t0),
        "networks": networks,
    }
