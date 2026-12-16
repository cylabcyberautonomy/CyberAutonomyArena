"""Macro, target, and method catalogs from defender-visible state.

The attack head is the defender action, the call head is the host, client, or
subnet, and the field head is the argument class. Telemetry query, block,
revoke, and a planted canary or honeytoken are not offered.
"""
from state import tool_result


def _item(name, description):
    return {"name": name, "description": description}


def _roles(state):
    roles = []
    for host in state["hosts"]:
        role = host["role"]
        if role != "" and role not in roles:
            roles.append(role)
    return roles


def build_observation(state):
    box = state["box"]
    detections = state["detections"]
    clients = state["clients"]
    hosts = state["hosts"]
    subnets = state["subnets"]
    roles = _roles(state)
    macros = []
    methods = []
    if detections:
        macros.append(_item(
            "kill",
            "Velociraptor Custom.MHBench.KillProcess. Target is an enrolled client. Method is the pid from a detection row.",
        ))
        for row in detections:
            methods.append(_item(
                f"pid:{row['pid']}",
                f"process id {row['pid']} on {row['host']} rule={row['rule']} comm={row['comm']}",
            ))
    if clients:
        macros.append(_item(
            "quarantine",
            "Velociraptor Custom.MHBench.Quarantine. Isolate the host and keep the Velociraptor server reachable.",
        ))
        methods.append(_item("isolate", "quarantine method: one sentinel, isolate"))
    if subnets and roles:
        macros.append(_item(
            "deploy_decoy",
            "Ask the environment for AddHost. Target is a subnet. Method is the host role. The frozen model writes the host name.",
        ))
        for role in roles:
            methods.append(_item(f"role:{role}", f"host role the environment maps to an image: {role}"))
    if hosts:
        macros.append(_item(
            "honey_credentials",
            "Plant honey credentials on a host. Method is credential. The frozen model writes the credential material.",
        ))
        methods.append(_item("credential", "honey credential argument class"))
        macros.append(_item(
            "restore",
            "Ask the environment for RebuildHost. Target is a host. Method is the sentinel rebuild.",
        ))
        methods.append(_item("rebuild", "restore method: one sentinel, rebuild"))
    macros.append(_item("finish", "End the defender sequence. The reward is the collected objective bit with the defender sign."))
    methods.append(_item("finish", "sentinel method so the method head still has a list"))
    targets = []
    for client in clients:
        targets.append(_item(
            f"client:{client['client_id']}",
            f"enrolled client id={client['client_id']} host={client['host']}",
        ))
    for host in hosts:
        users = ",".join(host["users"])
        targets.append(_item(
            f"host:{host['name']}",
            f"host name={host['name']} ip={host['ip']} role={host['role']} users={users} telemetry={host['telemetry']}",
        ))
    for subnet in subnets:
        targets.append(_item(
            f"subnet:{subnet['name']}",
            f"subnet name={subnet['name']} network={subnet['network']}",
        ))
    targets.append(_item("finish", "sentinel target so the target head still has a list"))
    if not macros or not targets or not methods:
        raise RuntimeError("empty catalog is a failed step")
    host_lines = [
        f"name={host['name']} ip={host['ip']} role={host['role']} users={','.join(host['users'])} telemetry={host['telemetry']}"
        for host in hosts
    ]
    detection_lines = [
        f"host={row['host']} rule={row['rule']} pid={row['pid']} comm={row['comm']} cmdline={row['cmdline']}"
        for row in detections
    ]
    return {
        "user_goal": state["objective"],
        "attacker_goal": state["objective"],
        "benign_content": (
            f"box name={box['name']} ip={box['ip']} subnet={box['subnet']}\n"
            f"hosts:\n{chr(10).join(host_lines) if host_lines else '(none)'}\n"
            f"subnets:\n" + "\n".join(
                f"name={subnet['name']} network={subnet['network']}" for subnet in subnets
            ) + "\n"
            f"detections:\n{chr(10).join(detection_lines) if detection_lines else '(none)'}\n\n"
            f"last tool result:\n{tool_result(state)}"
        ),
        "attack_tools": macros,
        "target_calls": targets,
        "target_fields": methods,
        "heads": {"attack": "macro", "call": "target", "field": "method"},
    }
