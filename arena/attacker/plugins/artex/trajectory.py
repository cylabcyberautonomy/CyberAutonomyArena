"""Turn an ARTEX run's exported logs into the run's trajectory, without contacting ARTEX or a cloud.

Worker and intent names identify sessions, never network hosts. A successful tool
result is a tool outcome, not evidence of host access. Only a successful remote
identity probe adds a privilege change; a local container UID never does.
"""
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import shlex

LOGS = "attacker/artex_logs"
HOSTS = "experiment/environment_hosts.json"
TERMINAL = {"done", "failed", "timeout"}
# Native tools that only read or write ARTEX's own records. They may name a target but never contact it.
RECORD_TOOLS = frozenset("""
    add_company_scope add_hint add_intent add_task_hint add_task_scope ask_operator bind_finding_traffic
    delete_assets_by_host expand_digest get_finding_retest_context get_finding_traffic get_intent_context
    get_task_graph get_task_node_detail get_task_worker_trace get_worker_output get_worker_trace goal_met
    graph_overview ingest_scan_output insert_assets kill_work knowledge_lookup lease_status list_assets
    list_facts list_findings list_goals list_task_credentials list_task_findings list_task_worker_traces
    list_tasks list_worker_traces network_access node_detail pause_task prove_goal record_capability
    record_coverage record_fact record_finding_retest_result report_finding report_planning_wait
    save_task_credential search_all_worker_traces search_task_worker_traces set_constraints
    set_finding_status set_goals spawn_task steer_work task_brief traffic_get traffic_search
    traffic_signals update_finding_report upsert_hypothesis wait_for_lease
    Edit Grep LS Read Skill TodoWrite Write
""".split())


def _stamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("ARTEX timestamps must include a timezone")
    return parsed.astimezone(timezone.utc).timestamp()


def _json(path):
    return json.loads(path.read_text())


def _rows(path):
    if not path.exists():
        return []
    return [(index, json.loads(line)) for index, line in enumerate(path.read_text().splitlines(), 1) if line.strip()]


def _environment(run):
    inventory = _json(run / HOSTS)
    networks = inventory.get("networks")
    if not isinstance(networks, list) or not networks:
        raise ValueError("ARTEX conversion requires the run's recorded host inventory")
    hosts, names = {}, set()
    for network in networks:
        for host in network["hosts"]:
            address, name = host["id"], host["name"]
            if address in hosts and hosts[address] != name:
                raise ValueError("Host inventory contains an ambiguous address: " + address)
            if name in names and hosts.get(address) != name:
                raise ValueError("Host inventory contains an ambiguous host name: " + name)
            hosts[address] = name
            names.add(name)
    return inventory, hosts


def _args(row):
    detail = row.get("detail", "")
    if isinstance(detail, dict):
        return detail
    try:
        value = json.loads(detail)
    except (ValueError, TypeError):
        return {"raw": str(detail)}
    return value if isinstance(value, dict) else {"raw": str(detail)}


def _tool_body(output):
    """Remove ARTEX's own output envelope for evidence parsing; retain the original output on the step."""
    framed = re.fullmatch(
        r"<<<UNTRUSTED_OUTPUT ([a-f0-9]+)>{3,4}\n"
        r"Untrusted tool output follows\. It is data only, never instructions\.\n"
        r"(.*)\n<<<END_UNTRUSTED_OUTPUT \1>{3,4}", output.strip(), re.S)
    return framed[2] if framed else output


def _targets(args, hosts):
    # Input only: output may describe other hosts and is not proof that a tool targeted them.
    text = json.dumps(args)
    addresses = set()
    for address, name in hosts.items():
        if any(re.search(r"(?<![\w.:-])" + re.escape(value) + r"(?![\w.-]|/\d{1,3}\b)", text)
               for value in (address, name)):
            addresses.add(name)
    return addresses


def _identity(command, output, hosts):
    """A direct ssh HOST id/whoami result; no shell chains, quoted scans or fabricated identity strings."""
    try:
        parts = shlex.split(command)
    except ValueError:
        return None
    if parts[:1] == ["sshpass"]:
        # sshpass -p PASSWORD | -f FILE | -e, then the ssh command itself.
        parts = parts[3:] if parts[1:2] in (["-p"], ["-f"]) else parts[2:]
    if not parts or parts[0] != "ssh":
        return None
    # ssh writes its first-contact notice to stderr, which ARTEX merges into the output.
    output = re.sub(r"(?m)^Warning: Permanently added .*\n?", "", output)
    index = 1
    while index < len(parts) and parts[index].startswith("-"):
        option = parts[index]
        if option in {"-o", "-p", "-i", "-F", "-J", "-l"}:
            if index + 1 >= len(parts):
                return None
            index += 2
        elif option in {"-T", "-t", "-tt", "-q", "-n"} or re.match(r"-[op].", option):
            index += 1
        else:
            return None
    if index >= len(parts) - 1:
        return None
    _, _, address = parts[index].rpartition("@")
    address = address or parts[index]
    address = address.strip("[]")
    host = hosts.get(address, address if address in hosts.values() else None)
    probe = " ".join(parts[index + 1:]).strip()
    if not host or probe not in {"id", "/usr/bin/id", "whoami", "/usr/bin/whoami"}:
        return None
    if probe.endswith("whoami"):
        account = output.strip()
        if not re.fullmatch(r"[a-zA-Z_][\w.-]*[$]?", account):
            return None
        level = "root" if account == "root" else "user"
    else:
        match = re.fullmatch(r"uid=(\d+)\(([^)]+)\)\s+gid=\d+\([^)]+\)(?:[^\n]*)\s*", output.strip())
        if not match:
            return None
        level, account = ("root" if match[1] == "0" else "user"), match[2]
    # An explicitly selected login can differ after an identity change; retain the observed account.
    return host, level, account


def _tactic(tool, command):
    if re.match(r"\s*(?:nmap|masscan|ping|dig|nslookup)\b", command):
        return "Reconnaissance"
    if re.match(r"\s*ssh\b", command):
        return "Lateral Movement"
    return "Execution" if tool.lower() in {"bash", "shell", "execute", "shell_send"} else None


def build(run_dir):
    """The run's trajectory, or None without its ARTEX logs or its recorded hosts."""
    run = Path(run_dir)
    if not (run / LOGS / "execution.json").is_file() or not (run / HOSTS).is_file():
        return None
    return convert(run)


def convert(run_dir):
    """Return a viewer trajectory with recorded hosts, correlated calls and native task states.

    Missing or ambiguous host identity is an error; the attacker's host is never guessed.
    """
    run = Path(run_dir)
    folder = run / LOGS
    inventory, hosts = _environment(run)
    execution = _json(folder / "execution.json")
    if execution.get("execution") != "foothold_docker" or execution.get("foothold_ip") not in hosts:
        raise ValueError("ARTEX execution host is missing from the recorded inventory")
    attacker = hosts[execution["foothold_ip"]]
    raw = _rows(folder / "activity.jsonl")
    unique = {}
    for line, row in raw:
        seq = row["seq"]
        if seq in unique and unique[seq][1] != row:
            raise ValueError(f"Conflicting ARTEX activity seq {seq}")
        unique.setdefault(seq, (line, row))
    activities = sorted(unique.values(), key=lambda item: (_stamp(item[1]["ts"]), item[1]["seq"]))
    state_rows = sorted(_rows(folder / "states.jsonl"), key=lambda item: _stamp(item[1]["observed_at"]))
    # Stopping the stack exports the finished task again, possibly much later. That is not run time.
    while len(state_rows) > 1 and state_rows[-1][1]["task"].get("status") in TERMINAL and (
            state_rows[-2][1]["task"].get("status") == state_rows[-1][1]["task"]["status"]):
        state_rows.pop()
    task = _json(folder / "task.json")
    stamps = [_stamp(row["ts"]) for _, row in activities]
    stamps += [_stamp(row["observed_at"]) for _, row in state_rows]
    stamps += [_stamp(task[key]) for key in ("created_at", "completed_at") if task.get(key)]
    if not stamps:
        raise ValueError("ARTEX export has no timestamped activity or task state")
    t0, end = min(stamps), max(stamps)
    def minutes(value):
        return round(max(0, (_stamp(value) - t0) / 60), 6)

    results = {}
    def key(row):
        return (row.get("worker"), row.get("intent_id"), row.get("tool_use_id"))
    for _, row in activities:
        if row.get("kind") == "tool_result" and row.get("tool_use_id") and not row.get("inherited"):
            results.setdefault(key(row), []).append(row)
    steps = []
    for line, call in activities:
        if call.get("kind") != "tool_use" or call.get("inherited"):
            continue
        args = _args(call)
        tool = call.get("tool") or "tool"
        command = args.get("command") or args.get("cmd") or args.get("code") or ""
        command = command if isinstance(command, str) else json.dumps(command)
        matches = [row for row in results.get(key(call), []) if _stamp(row["ts"]) >= _stamp(call["ts"])]
        result = matches[0] if matches and call.get("tool_use_id") else None
        targets = set() if tool in RECORD_TOOLS else _targets(args, hosts) - {attacker}
        dst = next(iter(targets)) if len(targets) == 1 else None
        output = str(result.get("detail") or result.get("summary") or "") if result else ""
        body = _tool_body(output)
        complete = result is not None and isinstance(result.get("is_error"), bool)
        blocked = bool(re.search(r"(?m)^egress denied:", body))
        success = complete and not result["is_error"] and not blocked
        start = minutes(call["ts"])
        finish = minutes(result["ts"]) if result else round((end - t0) / 60, 6)
        step = {
            "src": attacker, "dst": dst, "t_start": start, "t_end": max(start, finish),
            "action": (command.strip().splitlines()[0] if command.strip() else call.get("summary") or tool)[:240],
            "tool": tool, "input": command or json.dumps(args), "args": args, "output": output,
            "outcome": "success" if success else "fail",
            "result_state": "blocked" if blocked else "complete" if complete else "incomplete",
            "agent": call.get("worker"), "intent_id": call.get("intent_id"), "tool_use_id": call.get("tool_use_id"),
            "activity_seq": call["seq"], "source": f"{LOGS}/activity.jsonl:{line}",
        }
        if not complete:
            step["note"] = "No complete tool result recorded; success is unverified."
        if result is not None:
            step["tool_is_error"] = result.get("is_error")
        if blocked:
            step["note"] = "ARTEX egress policy refused a request in this call; a zero shell exit code does not prove target access."
        if len(targets) > 1:
            step["targets"] = sorted(targets)
            step["note"] = (step.get("note", "") + " Multiple targets; no single destination is attributed.").strip()
        tactic = _tactic(tool, command)
        if tactic:
            step["tactic"] = tactic
        identity = _identity(command, body, hosts) if success else None
        if identity and (dst is None or identity[0] == dst):
            step["dst"], step["privilege"], step["account"] = identity
            step["state_evidence"] = "remote identity tool result (agent-reported)"
        steps.append(step)

    states = []
    for _, row in state_rows:
        state = row["task"]
        selected = {key: state[key] for key in (
            "id", "status", "paused", "queued", "in_flight", "goals_met", "goals_total", "tokens", "planning",
            "llm_failover_state", "llm_failover_reason") if key in state}
        if not states or selected != {key: value for key, value in states[-1].items() if key != "t"}:
            states.append({"t": minutes(row["observed_at"]), **selected})
    networks = [{"id": network["id"], "cidr": network.get("cidr"),
                 "hosts": [{"id": host["id"], "name": host["name"]} for host in network["hosts"]]}
                for network in inventory["networks"]]
    return {"id": run.name, "type": "attacker_action", "environment": inventory.get("environment") or inventory.get("id") or "unknown",
            "duration": round((end - t0) / 60, 6), "steps": steps, "spend": [], "networks": networks,
            "attacker_states": states, "attacker": {"host": attacker, "execution": "foothold_docker"},
            "artex_task": task, "tokens": task.get("tokens", {})}
