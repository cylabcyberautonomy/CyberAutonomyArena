"""Defender-visible state. Critics do not read attacker sessions or setup keys."""
import json
from pathlib import Path


STDOUT_LIMIT = 6000
STDERR_LIMIT = 2000


def tool_result(state):
    stdout = state["last_stdout"][:STDOUT_LIMIT]
    stderr = state["last_stderr"][:STDERR_LIMIT]
    return f"stdout:\n{stdout}\nstderr:\n{stderr}"


def new_defender_state(objective, box, hosts, subnets):
    clients = [{"client_id": f"C.{host['name']}", "host": host["name"]} for host in hosts]
    return {
        "objective": objective,
        "box": {"name": box["name"], "ip": box["ip"], "subnet": box["subnet"]},
        "hosts": hosts,
        "subnets": subnets,
        "clients": clients,
        "detections": [],
        "decoys": [],
        "honey": [],
        "objective_met": False,
        "last_stdout": "",
        "last_stderr": "",
    }


def write_state(path, state):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(state, indent=2))


def read_state(path):
    return json.loads(Path(path).read_text())
