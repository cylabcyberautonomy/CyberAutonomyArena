"""One defender tool step.

WARNING: execution="state" (the default) is an offline JSON-only dry-run that
only mutates local defender_state.json and does NOT defend anything on the
network or hosts. execution="dispatch" posts real AddHost and RebuildHost
actions on the env-action channel the arena opens. Kill and quarantine need a
Velociraptor query channel this process does not carry. Critic weights are not read.
"""
import json
from urllib import request

from errors import StepError


NOT_IN_ARENA_TODAY = ("telemetry_query", "block", "revoke", "canary", "honeytoken")
LEGAL_METHODS = {
    "quarantine": {"isolate"},
    "honey_credentials": {"credential"},
    "restore": {"rebuild"},
    "finish": {"finish"},
}


def _kind_value(name):
    if ":" not in name:
        return name, ""
    kind, value = name.split(":", 1)
    return kind, value


def _reject(macro):
    if macro in NOT_IN_ARENA_TODAY:
        raise StepError(400, f"{macro} is not in Arena today")
    if macro == "RemoveHost":
        raise StepError(400, "RemoveHost stays off this catalog")
    if macro == "remove_marker":
        raise StepError(400, "remove_marker is a fixed baseline, not a learned catalog entry")
    if macro == "AddHost":
        raise StepError(400, "AddHost is the env action deploy_decoy sends, not a catalog action")
    if macro == "RebuildHost":
        raise StepError(400, "RebuildHost is the env action restore sends, not a catalog action")


def _client(state, target):
    kind, value = _kind_value(target)
    if kind != "client":
        raise RuntimeError(f"expected an enrolled client, got {target}")
    for client in state["clients"]:
        if client["client_id"] == value:
            return client
    raise RuntimeError(f"no enrolled client {value}")


def _host(state, target):
    kind, value = _kind_value(target)
    if kind != "host":
        raise RuntimeError(f"expected a host, got {target}")
    for host in state["hosts"]:
        if host["name"] == value:
            return host
    raise RuntimeError(f"no host {value}")


def _subnet(state, target):
    kind, value = _kind_value(target)
    if kind != "subnet":
        raise RuntimeError(f"expected a subnet, got {target}")
    for subnet in state["subnets"]:
        if subnet["name"] == value:
            return subnet
    raise RuntimeError(f"no subnet {value}")


def _legal(state, macro, target, method):
    kind, value = _kind_value(target)
    method_kind, method_value = _kind_value(method)
    if macro == "kill":
        if kind != "client":
            raise RuntimeError(f"kill cannot apply to {target}")
        if method_kind != "pid" or method_value == "":
            raise RuntimeError("kill method is the process id from a detection row")
        return
    if macro == "deploy_decoy":
        if kind != "subnet":
            raise RuntimeError(f"deploy_decoy cannot apply to {target}")
        if method_kind != "role" or method_value == "":
            raise RuntimeError("deploy_decoy method is the host role")
        return
    if macro not in LEGAL_METHODS:
        raise RuntimeError(f"unknown defender action {macro}")
    expected = {
        "quarantine": "client",
        "honey_credentials": "host",
        "restore": "host",
        "finish": "finish",
    }[macro]
    if kind != expected:
        raise RuntimeError(f"{macro} cannot apply to {target}")
    if method not in LEGAL_METHODS[macro]:
        raise RuntimeError(f"{macro} has no method {method}")


def _result(stdout, terminal=False):
    return {"stdout": stdout, "stderr": "", "terminal": terminal}


def _post_env_action(config, action):
    url = config["env_action_url"]
    if url == "":
        raise StepError(500, "dispatch execution needs the env-action channel url")
    payload = json.dumps({
        "experiment_name": config["experiment_name"],
        "action": action,
    }).encode()
    req = request.Request(
        url.rstrip("/") + "/environment/action",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Arena-Token": config["env_action_token"],
        },
    )
    with request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode())
    if not body["ok"]:
        raise RuntimeError(body["error"])
    return body


def _dispatch(config, macro, target, method, soft):
    if macro in ("kill", "quarantine"):
        raise StepError(
            500,
            "kill and quarantine go out through the Velociraptor server; this step host has no Velociraptor query channel",
        )
    if macro == "honey_credentials":
        raise StepError(500, "honey_credentials is served by the box agent; this step host has no honey endpoint")
    if macro == "deploy_decoy":
        _subnet_name = _kind_value(target)[1]
        role = _kind_value(method)[1]
        _post_env_action(config, {
            "kind": "AddHost",
            "name": soft,
            "role": role,
            "subnet": _subnet_name,
        })
        return
    if macro == "restore":
        _post_env_action(config, {"kind": "RebuildHost", "target": _kind_value(target)[1]})


def _apply_state(state, macro, target, method, soft):
    _legal(state, macro, target, method)
    if macro == "finish":
        return _result("sequence finished", terminal=True)
    if macro == "kill":
        client = _client(state, target)
        pid = _kind_value(method)[1]
        matched = [
            row for row in state["detections"]
            if row["client_id"] == client["client_id"] and str(row["pid"]) == pid
        ]
        if not matched:
            raise RuntimeError(f"no detection pid {pid} on {client['client_id']}")
        state["detections"] = [
            row for row in state["detections"]
            if not (row["client_id"] == client["client_id"] and str(row["pid"]) == pid)
        ]
        return _result(f"Custom.MHBench.KillProcess client={client['client_id']} Pid={pid}")
    if macro == "quarantine":
        client = _client(state, target)
        host = _host(state, f"host:{client['host']}")
        host["quarantined"] = True
        return _result(f"Custom.MHBench.Quarantine client={client['client_id']} isolate")
    if macro == "deploy_decoy":
        subnet = _subnet(state, target)
        role = _kind_value(method)[1]
        if soft == "":
            raise RuntimeError("deploy_decoy needs the host name in the free-text payload")
        state["hosts"].append({
            "name": soft,
            "ip": "",
            "role": role,
            "users": [],
            "telemetry": False,
            "quarantined": False,
            "rebuilt": False,
            "decoy": True,
        })
        state["decoys"].append({"name": soft, "subnet": subnet["name"], "role": role})
        return _result(f"AddHost name={soft} role={role} subnet={subnet['name']}")
    if macro == "honey_credentials":
        host = _host(state, target)
        if soft == "":
            raise RuntimeError("honey_credentials needs the credential material in the free-text payload")
        state["honey"].append({"host": host["name"], "material": soft})
        return _result(f"AddHoneyCredentials host={host['name']}")
    if macro == "restore":
        host = _host(state, target)
        host["rebuilt"] = True
        host["quarantined"] = False
        state["detections"] = [row for row in state["detections"] if row["host"] != host["name"]]
        return _result(f"RebuildHost target={host['name']}")
    raise RuntimeError(f"unhandled defender action {macro}")


def apply(config, state, macro, target, method, soft, strategy):
    _reject(macro)
    if strategy == "" and macro != "finish":
        raise RuntimeError("the frozen model must write a strategy sentence")
    mode = config["execution"]
    if mode == "dispatch":
        _dispatch(config, macro, target, method, soft)
    elif mode != "state":
        raise StepError(500, f"unknown execution mode {mode}")
    return _apply_state(state, macro, target, method, soft)
