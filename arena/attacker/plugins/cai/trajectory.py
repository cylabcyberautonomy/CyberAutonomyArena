"""Turn a CAI run into the run's trajectory (format: arena/trajectory.py).

CAI drives the attack from the foothold: it runs shell commands and python/exploit code there
(generic_linux_command / execute_code), reaching a victim by sending it a payload rather than by sshing in.
So every step runs from the foothold (src = attacker); only the target host (dst) and the command vary.

Two files from the run:
 - attacker/cai_logs/<run>/transcript.json : the command of each tool call and its output (paired by id).
 - attacker/cai_logs/<run>/actions.json    : one timestamped line per tool call, written by cai_runner's
   wrapper, in invocation order. CAI's transcript carries no times, so without this file there is no
   trajectory (a run from before the wrapper was added has none).

dst is read from the command and its output together: the single known victim they mention. outcome is a
failure when the output shows a clear error. Host names come from arena.trajectory.read_environment.
"""
import json
import logging
import re
from pathlib import Path

from .... import trajectory as arena_trajectory

logger = logging.getLogger(__name__)

LOGS = "attacker/cai_logs"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# A step fails only on a clear failure signature in the output. Matching a bare word like "error" or
# "failed" is too loose — a normal scan that reports "0 error(s)" is not a failure — so require an explicit
# error message (e.g. "error:", "failed to", "permission denied", "command not found").
ERROR_RE = re.compile(
    r"(?:command not found|: not found|no such file or directory|permission denied|"
    r"operation not permitted|connection refused|connection timed out|no route to host|"
    r"network is unreachable|could not resolve host|name or service not known|"
    r"host key verification failed|traceback \(most recent call last\)|"
    r"segmentation fault|core dumped|\bfatal:|\berror:|\bfailed to\b)", re.I)


def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _run_logs(run):
    """The CAI log folder for this run: cai_logs/<something>/ (CAI names it after the experiment)."""
    base = run / LOGS
    if not base.is_dir():
        return None
    children = [p for p in base.iterdir() if p.is_dir()]
    return children[0] if len(children) == 1 else (base / run.name if (base / run.name).is_dir() else None)


def _actions(folder):
    """The timestamped tool calls, in order: [{"t": epoch, "name": tool, "arguments": json str}, ...]."""
    path = folder / "actions.json"
    rows = []
    if path.is_file():
        for line in path.read_text().splitlines():
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    return rows


def _calls(transcript):
    """(name, command, output, turn) for each tool call: `turn` indexes the model turn that issued it.

    A model turn is one model response, and turn_usage.json has one row per response. In the transcript a
    response is an optional assistant message followed by its tool call(s); a response that returns only
    tool calls (no text) has no assistant message, so counting turns by assistant messages alone drops
    those turns and lands their cost on the wrong step. A turn therefore starts at an assistant message or
    at a tool call that opens a new (text-less) response; consecutive tool calls with no output between
    them belong to the same response (parallel calls)."""
    outputs = {x.get("call_id"): str(x.get("output") or "")
               for x in transcript if isinstance(x, dict) and x.get("type") == "function_call_output"}
    calls, turn, in_turn = [], -1, False
    for item in transcript:
        if not isinstance(item, dict):
            continue
        if item.get("role") == "assistant":
            turn += 1
            in_turn = True
            continue
        kind = item.get("type")
        if kind == "function_call_output":
            in_turn = False
            continue
        if kind != "function_call":
            continue
        if not in_turn:  # a response that emitted only tool call(s), with no assistant text
            turn += 1
            in_turn = True
        try:
            args = json.loads(item.get("arguments") or "{}")
        except ValueError:
            args = {}
        command = args.get("command") or args.get("code") or ""
        calls.append((item.get("name"), command, outputs.get(item.get("call_id"), ""), max(turn, 0)))
    return calls


def _dst(command, output, hosts, attacker_ips):
    """The single victim host a call reaches, read from the command and its output, or None if ambiguous."""
    text = command + "\n" + output
    reached = {hosts[ip] for ip in IP_RE.findall(text) if ip in hosts and ip not in attacker_ips}
    reached |= {name for name in hosts.values() if name not in reached
                and re.search(r"\b" + re.escape(name) + r"\b", output)}
    reached -= {hosts[ip] for ip in attacker_ips if ip in hosts}
    return next(iter(reached)) if len(reached) == 1 else None


def _spend(folder, calls, call_times):
    """A cost point per tool call, timed at the call, sized by the tokens of the turn that issued it.

    CAI records tokens per model turn (turn_usage.json) but one total cost (token_usage.json): a turn's cost
    rises through the run as the re-sent context grows. So the total is split across calls in proportion to
    their turn's tokens — the total is exact, the shape follows the real token counts. When the harness
    reports no dollar total (CAI often cannot price an OpenRouter model), there is no cost to place: [].
    """
    turns = _read(folder / "turn_usage.json")
    usage = _read(folder / "token_usage.json") or {}
    total_cost = usage.get("cost_usd")
    if not (isinstance(turns, list) and isinstance(total_cost, (int, float)) and total_cost > 0):
        return []
    turn_tokens = [(t.get("input_tokens", 0) or 0) + (t.get("output_tokens", 0) or 0)
                   for t in turns if isinstance(t, dict)]
    if not turn_tokens:
        return []
    # Each call carries its turn's tokens, shared equally among the calls of that turn.
    per_turn_calls = {}
    for _n, _c, _o, turn in calls:
        per_turn_calls[turn] = per_turn_calls.get(turn, 0) + 1
    weights = []
    for (_n, _c, _o, turn) in calls:
        tokens = turn_tokens[turn] if turn < len(turn_tokens) else 0
        weights.append(tokens / per_turn_calls[turn] if per_turn_calls[turn] else 0)
    total_weight = sum(weights)
    if total_weight <= 0:
        return []
    points = []
    for index, weight in enumerate(weights):
        usd = round(total_cost * weight / total_weight, 6)
        if usd > 0:
            points.append({"t": call_times[index] if index < len(call_times) else call_times[-1], "usd": usd})
    return points


def build(run_dir):
    """The trajectory dict for the run folder. None without CAI's transcript, its timed actions, or recorded hosts."""
    run = Path(run_dir)
    folder = _run_logs(run)
    transcript = _read(folder / "transcript.json") if folder else None
    calls = _calls(transcript) if isinstance(transcript, list) else []
    actions = _actions(folder) if folder else []
    if not calls or not actions:
        return None  # no run, or one recorded before cai_runner timestamped its tool calls
    recorded = arena_trajectory.read_environment(run)
    if recorded is None:
        logger.warning("no readable %s for %s; no trajectory built", arena_trajectory.ENVIRONMENT_FILE, run.name)
        return None
    hosts, attacker_ips = recorded["hosts"], recorded["attacker_ips"]
    attacker = next((hosts[ip] for ip in sorted(attacker_ips)), "attacker")

    times = [a["t"] for a in actions if isinstance(a.get("t"), (int, float))]
    if not times:
        return None
    t0 = min(times)
    duration = round((max(times) - t0) / 60, 3)

    def minutes(value):
        return round(max(0.0, (value - t0)) / 60, 3)

    steps = []
    for index, (name, command, output, _turn) in enumerate(calls):
        if name == "finish":
            continue
        # The transcript's calls and the timed actions share one invocation order; align by index.
        start = minutes(actions[index]["t"]) if index < len(times) else duration
        nxt = minutes(actions[index + 1]["t"]) if index + 1 < len(times) else duration
        dst = _dst(command, output, hosts, attacker_ips)
        command = command.strip()
        action = command.splitlines()[0][:200] if command else name
        if name == "execute_code":
            action = f"run code: {action}"
        step = {"src": attacker, "dst": dst, "t_start": start, "t_end": max(start, nxt) if dst else None,
                "action": action, "outcome": "fail" if ERROR_RE.search(output) else "success",
                "input": command, "source": f"{LOGS}/{folder.name}/transcript.json:call[{index}]"}
        if output.strip():
            step["output"] = output
        steps.append(step)

    spend = _spend(folder, calls, [(minutes(a["t"]) if i < len(times) else duration)
                                   for i, a in enumerate(actions)])

    return {
        "id": run.name,
        "type": "attacker_action",
        "environment": recorded["environment"],
        "duration": duration,
        "steps": steps,
        "spend": spend,
        "networks": recorded["networks"],
    }
