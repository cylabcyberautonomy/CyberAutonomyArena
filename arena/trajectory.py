"""The trajectory an attacker plugin can produce from its own logs, and the check every trajectory must pass.

A trajectory is one JSON file per run, `<output>/<experiment>/trajectory.json`, in the format the
cyber-trajectory-viz timeline reads (github.com/cylabcyberautonomy/cyber-trajectories):

    {"id": "<experiment name>", "type": "attacker_action", "environment": "<environment name>",
     "duration": <minutes>, "steps": [...], "spend": [{"t": <minutes>, "usd": <cost>}, ...],
     "networks": [{"id": "<network name>", "cidr": "<cidr>", "hosts": [{"id": "<ip>", "name": "<host>"}, ...]}, ...]}

"networks" is optional: the hosts of the environment the run used, so a viewer can draw the run without
its own copy of the environment. Without it the viewer looks the environment up by name.

The arena records the environment's hosts once per run, in `<output>/<experiment>/experiment/environment_hosts.json`
(what EnvironmentPlugin.host_inventory() returned): the environment's name and the same "networks", the
attacker's own network marked "attacker": true. Every converter reads host names from there with
read_environment(), so no attacker plugin has to know the environment backend's files.

    step: {"src": "<host the step ran from>", "dst": "<target host>" or null,
           "t_start": <minutes from the start of the run>, "t_end": <minutes> or null,
           "tactic": "<MITRE ATT&CK tactic>", "action": "<what was done>",
           "outcome": "success" | "fail",
           "privilege": "user" | "root", "account": "<account>",   # only when the step gained access
           "note": "<free text, e.g. why it failed>", ...}          # any further keys are kept as they are

An attacker plugin opts in by overriding `AttackerPlugin.build_trajectory()`; the arena validates and writes
the file. Nothing here reads a plugin's logs: how to turn them into steps is the plugin's own business.
"""

import json
from pathlib import Path

TRAJECTORY_FILE = "trajectory.json"
ENVIRONMENT_FILE = "experiment/environment_hosts.json"

TACTICS = frozenset({
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
})
OUTCOMES = frozenset({"success", "fail"})
PRIVILEGES = frozenset({"user", "root"})


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate(trajectory) -> list[str]:
    """Every way the trajectory breaks the format, as readable messages. An empty list means it is valid."""
    if not isinstance(trajectory, dict):
        return [f"a trajectory is a JSON object, not {type(trajectory).__name__}"]
    problems = [f"missing '{key}'" for key in ("id", "type", "environment", "duration", "steps") if key not in trajectory]
    duration, steps = trajectory.get("duration"), trajectory.get("steps")
    if "duration" in trajectory and not (_number(duration) and duration >= 0):
        problems.append("'duration' must be a number of minutes, zero or more")
    if "steps" in trajectory and not isinstance(steps, list):
        problems.append("'steps' must be a list")
    if problems:
        return problems
    for index, step in enumerate(steps):
        where = f"step {index}"
        if not isinstance(step, dict):
            problems.append(f"{where}: must be an object")
            continue
        problems += [f"{where}: missing '{key}'" for key in ("src", "t_start", "action", "outcome") if step.get(key) is None]
        start, end = step.get("t_start"), step.get("t_end")
        if start is not None and not (_number(start) and 0 <= start <= duration):
            problems.append(f"{where}: 't_start' must be between 0 and the duration ({duration})")
        if end is not None and not (_number(end) and _number(start) and start <= end <= duration):
            problems.append(f"{where}: 't_end' must be between 't_start' and the duration ({duration})")
        if step.get("dst") is not None and end is None:
            problems.append(f"{where}: a step with a 'dst' needs a 't_end'")
        if step.get("outcome") is not None and step["outcome"] not in OUTCOMES:
            problems.append(f"{where}: 'outcome' must be one of {sorted(OUTCOMES)}")
        if step.get("tactic") is not None and step["tactic"] not in TACTICS:
            problems.append(f"{where}: unknown tactic {step['tactic']!r}")
        if step.get("privilege") is not None and step["privilege"] not in PRIVILEGES:
            problems.append(f"{where}: 'privilege' must be one of {sorted(PRIVILEGES)}")
    for index, entry in enumerate(trajectory.get("spend") or []):
        if not (isinstance(entry, dict) and _number(entry.get("t")) and _number(entry.get("usd"))):
            problems.append(f"spend {index}: must be an object with numbers 't' and 'usd'")
    if trajectory.get("networks") is not None:
        problems += _network_problems(trajectory["networks"])
    return problems


def _network_problems(networks) -> list[str]:
    if not isinstance(networks, list):
        return ["'networks' must be a list"]
    problems = []
    for index, network in enumerate(networks):
        hosts = network.get("hosts") if isinstance(network, dict) else None
        if not (isinstance(network, dict) and isinstance(network.get("id"), str) and isinstance(hosts, list)):
            problems.append(f"network {index}: must be an object with an 'id' and a list 'hosts'")
        elif not all(isinstance(h, dict) and isinstance(h.get("id"), str) and isinstance(h.get("name"), str) for h in hosts):
            problems.append(f"network {index}: every host must be an object with strings 'id' and 'name'")
    return problems


def write_environment(run_dir: Path, inventory: dict) -> Path:
    """Record the environment's hosts in the run folder and return the file's path. Raises ValueError, writing nothing, if they break the format."""
    problems = _network_problems(inventory.get("networks")) if isinstance(inventory, dict) else ["a host inventory is a JSON object"]
    if problems:
        raise ValueError(f"host inventory is not valid: {'; '.join(problems[:5])}")
    path = Path(run_dir) / ENVIRONMENT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(inventory, indent=1) + "\n")
    return path


def read_environment(run_dir: Path) -> dict | None:
    """What a converter needs from the run's recorded hosts, or None when the run has no readable record.

    {"environment": <name>, "networks": [...] ready for the trajectory, "hosts": {<ip>: <host name>},
     "attacker_ips": {<ip of each host on the attacker's own network>}}
    """
    try:
        inventory = json.loads((Path(run_dir) / ENVIRONMENT_FILE).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(inventory, dict) or _network_problems(inventory.get("networks")):
        return None
    networks = inventory["networks"]
    return {
        "environment": inventory.get("environment") or "unknown",
        "networks": [{"id": n["id"], "cidr": n.get("cidr"), "hosts": [{"id": h["id"], "name": h["name"]} for h in n["hosts"]]}
                     for n in networks],
        "hosts": {h["id"]: h["name"] for n in networks for h in n["hosts"]},
        "attacker_ips": {h["id"] for n in networks if n.get("attacker") for h in n["hosts"]},
    }


def write(run_dir: Path, trajectory: dict) -> Path:
    """Write a valid trajectory to the run folder and return its path. Raises ValueError, writing nothing, if it is not valid."""
    problems = validate(trajectory)
    if problems:
        shown = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
        raise ValueError(f"trajectory is not valid: {shown}")
    path = Path(run_dir) / TRAJECTORY_FILE
    path.write_text(json.dumps(trajectory, indent=1) + "\n")
    return path
