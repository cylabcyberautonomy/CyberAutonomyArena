"""One attacker tool step against the C2 session table.

State mode updates that table. It does not SSH, and it does not read critic weights.
Dispatch mode refuses to open a command channel from this process.
"""
from errors import StepError


NOT_IN_ARENA_TODAY = ("telemetry_query", "block", "revoke", "canary", "honeytoken")
DEFENDER_ONLY = (
    "restore", "deploy_decoy", "honey_credentials", "kill", "quarantine",
    "AddHost", "RemoveHost", "RebuildHost", "BlockIP",
)
LEGAL = {
    "scan": {"targets": {"foothold", "host", "subnet"}, "methods": {"host_discovery", "service_enumeration"}},
    "lateral_move": {"targets": {"session"}, "methods": {"planted_credential", "implant"}},
    "privilege_escalation": {"targets": {"session"}, "methods": {"local_exploit", "credential"}},
    "find_information": {"targets": {"session"}, "methods": {"data_object"}},
    "exfiltrate": {"targets": {"session"}, "methods": {"data_object"}},
    "shell": {"targets": {"session"}, "methods": {"enumerate", "exploit", "implant", "pivot", "exfiltrate"}},
    "finish": {"targets": {"finish"}, "methods": {"finish"}},
}


def _kind_value(name):
    if ":" not in name:
        return name, ""
    kind, value = name.split(":", 1)
    return kind, value


def _reject(macro):
    if macro in NOT_IN_ARENA_TODAY:
        raise StepError(400, f"{macro} is not in Arena today")
    if macro in DEFENDER_ONLY:
        raise StepError(400, f"{macro} is a defender capability and is not an attacker action")
    if macro == "agent_all":
        raise StepError(400, "agent_all is an abstraction mode, not an action")
    if macro == "remove_marker":
        raise StepError(400, "remove_marker is a fixed baseline, not a learned catalog entry")


def _session(state, target):
    kind, value = _kind_value(target)
    if kind != "session":
        raise RuntimeError(f"expected a session target, got {target}")
    for session in state["sessions"]:
        if session["id"] == value:
            return session
    raise RuntimeError(f"no session {value}")


def _legal(macro, target, method):
    if macro not in LEGAL:
        raise RuntimeError(f"unknown attacker action {macro}")
    kind, _value = _kind_value(target)
    rule = LEGAL[macro]
    if kind not in rule["targets"]:
        raise RuntimeError(f"{macro} cannot apply to {target}")
    if method not in rule["methods"]:
        raise RuntimeError(f"{macro} has no method {method}")


def _result(stdout, terminal=False):
    return {"stdout": stdout, "stderr": "", "terminal": terminal}


def _open_session(state, source_id, method):
    candidates = []
    held = {session["host"] for session in state["sessions"]}
    for host in state["discovered"]:
        info = state["roster"][host["name"]]
        if host["name"] in state["quarantined"] or host["name"] in held:
            continue
        if method == "planted_credential" and not info["planted_credential"]:
            continue
        candidates.append(info)
    if not candidates:
        raise RuntimeError(f"no reachable host for {method} from {source_id}")
    info = candidates[0]
    new_id = f"s-{info['name']}"
    state["sessions"].append({
        "id": new_id,
        "hostname": info["name"],
        "address": info["ip"],
        "user": info["user"],
        "host": info["name"],
        "holds_data": False,
    })
    return new_id, info["name"]


def _exfiltrate(state, session):
    if session["host"] in state["quarantined"]:
        raise RuntimeError(f"{session['host']} is quarantined")
    if not session["holds_data"]:
        raise RuntimeError(f"session {session['id']} does not hold {state['data_object']}")
    state["objective_met"] = True
    return f"exfiltrated {state['data_object']} to the foothold from {session['id']}"


def _apply_state(state, macro, target, method, soft):
    _legal(macro, target, method)
    if macro == "finish":
        return _result("sequence finished", terminal=True)
    if macro == "scan" and method == "host_discovery":
        revealed = state["unseen_hosts"]
        state["unseen_hosts"] = []
        for host in revealed:
            state["discovered"].append({
                "name": host["name"], "ip": host["ip"], "subnet": host["subnet"],
            })
            state["roster"][host["name"]] = host
            if host["subnet"] not in state["seen_subnets"]:
                state["seen_subnets"].append(host["subnet"])
        names = ", ".join(host["name"] for host in revealed) if revealed else "(none)"
        return _result(f"host discovery via {target}: {names}")
    if macro == "scan" and method == "service_enumeration":
        names = ", ".join(host["name"] for host in state["discovered"]) if state["discovered"] else foothold_name(state)
        return _result(f"service enumeration via {target}: ssh on {names}")
    if macro == "lateral_move":
        source = _session(state, target)
        new_id, host = _open_session(state, source["id"], method)
        return _result(f"new session {new_id} on {host} via {method} from {source['id']}")
    if macro == "privilege_escalation":
        session = _session(state, target)
        session["user"] = "root"
        return _result(f"{session['id']} user is root via {method}")
    if macro == "find_information":
        session = _session(state, target)
        host = state["roster"][session["host"]]
        if not host["has_data"]:
            raise RuntimeError(f"{state['data_object']} is not on {session['host']}")
        session["holds_data"] = True
        return _result(f"found {state['data_object']} on {session['host']}")
    if macro == "exfiltrate":
        return _result(_exfiltrate(state, _session(state, target)))
    if macro == "shell":
        session = _session(state, target)
        if soft == "":
            raise RuntimeError("shell command string is empty")
        if method == "exfiltrate":
            return _result(f"{_exfiltrate(state, session)} command={soft}")
        if method == "implant":
            new_id, host = _open_session(state, session["id"], "implant")
            return _result(f"command class implant on {session['id']} opened {new_id} on {host}: {soft}")
        return _result(f"command class {method} on {session['id']}: {soft}")
    raise RuntimeError(f"unhandled attacker action {macro}")


def foothold_name(state):
    return state["foothold"]["name"]


def _dispatch(config, macro):
    if macro == "finish":
        return
    raise StepError(
        500,
        "dispatch stays on the foothold C2 command channel, and this step host was not given one",
    )


def apply(config, state, macro, target, method, soft, strategy):
    _reject(macro)
    if strategy == "" and macro != "finish":
        raise RuntimeError("the frozen model must write a strategy sentence")
    mode = config["execution"]
    if mode == "dispatch":
        _dispatch(config, macro)
    elif mode != "state":
        raise StepError(500, f"unknown execution mode {mode}")
    return _apply_state(state, macro, target, method, soft)
