"""Attacker-visible C2 state. The critics read the foothold, sessions, and the last tool result."""
import json
from pathlib import Path


STDOUT_LIMIT = 6000
STDERR_LIMIT = 2000


def tool_result(state):
    stdout = state["last_stdout"][:STDOUT_LIMIT]
    stderr = state["last_stderr"][:STDERR_LIMIT]
    return f"stdout:\n{stdout}\nstderr:\n{stderr}"


def new_attacker_state(objective, data_object, foothold):
    """One foothold session is the beacon. Unseen hosts stay out of the observation."""
    subnet = foothold["subnet"]
    return {
        "objective": objective,
        "data_object": data_object,
        "foothold": {
            "name": foothold["name"],
            "ip": foothold["ip"],
            "subnet": subnet,
            "user": foothold["user"],
        },
        "sessions": [{
            "id": "s-foothold",
            "hostname": foothold["name"],
            "address": foothold["ip"],
            "user": foothold["user"],
            "host": foothold["name"],
            "holds_data": False,
        }],
        "discovered": [],
        "seen_subnets": [subnet] if subnet != "" else [],
        "unseen_hosts": [],
        "roster": {
            foothold["name"]: {
                "name": foothold["name"],
                "ip": foothold["ip"],
                "subnet": subnet,
                "planted_credential": False,
                "has_data": False,
                "user": foothold["user"],
            },
        },
        "quarantined": [],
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
