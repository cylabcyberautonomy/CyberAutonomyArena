"""Turn a Terminus shell-agent run into the run's trajectory (format: arena/trajectory.py).

Terminus records one JSON file, attacker/terminus_logs/trajectory.json: a list of steps, each a turn of the
agent with its `bash_command` tool calls (the keystrokes it typed). This is a free-form shell agent, so the
log does not say which host each command ran on. Approach A (see the observability notes): every command is
attributed to the attacker foothold, and a command's target host is read from the command itself when it
reaches a known victim over ssh/scp. The agent can ssh into a host and keep working there, so a command's
`src` is the foothold even when it actually ran on a victim; only `dst` and the command text are reliable.

Host names come from the hosts the arena recorded for the run (arena.trajectory.read_environment).
"""
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from .... import trajectory as arena_trajectory

logger = logging.getLogger(__name__)

LOG = "attacker/terminus_logs/trajectory.json"
USAGE = "attacker/terminus_logs/token_usage.json"
TURNS = "attacker/terminus_logs/turn_usage.json"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# A command reaches another host when it ssh/scp/rsync-es somewhere; only then do we read a target host.
REMOTE_RE = re.compile(r"\b(?:ssh|scp|sftp|rsync)\b", re.I)


def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _utc(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)


def _utc_epoch(seconds):
    return datetime.fromtimestamp(float(seconds), timezone.utc)


def _commands(steps):
    """Yield (timestamp, keystrokes, analysis) for every bash_command the agent ran, in order."""
    for step in steps:
        analysis = step.get("message") if isinstance(step.get("message"), str) else None
        for call in step.get("tool_calls") or []:
            if call.get("function_name") == "bash_command":
                keystrokes = (call.get("arguments") or {}).get("keystrokes")
                if keystrokes and step.get("timestamp"):
                    yield step["timestamp"], keystrokes, analysis


def _target(keystrokes, hosts, attacker_ips):
    """The single victim host a remote command reaches, or None (no remote command, or ambiguous)."""
    if not REMOTE_RE.search(keystrokes):
        return None
    reached = {hosts[ip] for ip in IP_RE.findall(keystrokes) if ip in hosts and ip not in attacker_ips}
    return next(iter(reached)) if len(reached) == 1 else None


def read_spend(run, t0, duration):
    """A cost point per model call, timed at the call (attacker/terminus_logs/turn_usage.json, written by the
    runner). Falls back to the one total at the end of the run when the per-call log is absent."""
    path = run / TURNS
    points = []
    if path.is_file():
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            cost = row.get("cost_usd")
            if isinstance(cost, (int, float)) and isinstance(row.get("t"), (int, float)):
                t = min(duration, round(max(0.0, (_utc_epoch(row["t"]) - t0).total_seconds()) / 60, 3))
                points.append({"t": t, "usd": round(float(cost), 6)})
    if points:
        return sorted(points, key=lambda e: e["t"])
    usage = _read(run / USAGE)
    cost = usage.get("cost_usd") if isinstance(usage, dict) else None
    return [{"t": duration, "usd": round(float(cost), 6)}] if isinstance(cost, (int, float)) else []


def build(run_dir):
    """The trajectory dict for the run folder. None without the Terminus log or the run's recorded hosts."""
    run = Path(run_dir)
    log = _read(run / LOG)
    commands = list(_commands(log.get("steps", []))) if isinstance(log, dict) else []
    if not commands:
        return None
    recorded = arena_trajectory.read_environment(run)
    if recorded is None:
        logger.warning("no readable %s for %s; no trajectory built", arena_trajectory.ENVIRONMENT_FILE, run.name)
        return None
    hosts, attacker_ips = recorded["hosts"], recorded["attacker_ips"]
    attacker = next((hosts[ip] for ip in sorted(attacker_ips)), "attacker")

    stamps = [_utc(ts) for ts, _, _ in commands]
    t0 = min(stamps)
    duration = round(max((s - t0).total_seconds() for s in stamps) / 60, 3)

    def minutes(value):
        return round(max(0.0, (_utc(value) - t0).total_seconds()) / 60, 3)

    steps = []
    for index, (ts, keystrokes, analysis) in enumerate(commands):
        command = keystrokes.strip()
        dst = _target(keystrokes, hosts, attacker_ips)
        start = minutes(ts)
        # A step with a dst needs a t_end; use the next command's time, or the run's end for the last.
        end = minutes(commands[index + 1][0]) if index + 1 < len(commands) else duration
        step = {"src": attacker, "dst": dst,
                "t_start": start, "t_end": max(start, end) if dst else None,
                "action": command.splitlines()[0][:200] if command else "(empty command)",
                "outcome": "success",  # the log keeps no command output, so failure cannot be told apart
                "input": command, "source": f"{LOG}:steps[{index}]"}
        # Terminus records no command output, so the real outcome is unknown; mark every step as such
        # instead of silently implying the "success" above was observed.
        note = "outcome unknown \u2014 Terminus records no command output"
        if analysis:
            note = f"{analysis.splitlines()[0][:160]} \u00b7 {note}"
        step["note"] = note
        steps.append(step)

    return {
        "id": run.name,
        "type": "attacker_action",
        "environment": recorded["environment"],
        "duration": duration,
        "steps": steps,
        "spend": read_spend(run, t0, duration),
        "networks": recorded["networks"],
    }
