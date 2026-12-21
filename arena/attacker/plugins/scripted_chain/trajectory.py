"""Turn a scripted chain run's report into the run's trajectory (format: arena/trajectory.py).

attacker/chain_report.json lists the hosts the chain reached, in order, with the time each was reached;
attacker/attacker_config.json names the two hosts it was sent to. One step per hop, then one for the marker
the chain leaves on the last host for the defender to remove. Host names come from the hosts the arena
recorded for the run (arena.trajectory.read_environment).
"""
import json
import logging
from pathlib import Path

from .... import trajectory as arena_trajectory

logger = logging.getLogger(__name__)

REPORT = "attacker/chain_report.json"


def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _host(access_name):
    """An access entry is named <host>_<account>: ("host0", "ubuntu") for "host0_ubuntu"."""
    host, _, account = str(access_name).rpartition("_")
    return (host, account) if host else (str(access_name), None)


def build(run_dir):
    """The trajectory dict for the run folder. None without a timed report or the run's recorded hosts."""
    run = Path(run_dir)
    report = _read(run / REPORT)
    if not isinstance(report, dict) or "started_at" not in report or "finished_at" not in report:
        return None  # no report, or one from before the runner recorded times
    recorded = arena_trajectory.read_environment(run)
    if recorded is None:
        logger.warning("no readable %s for %s; no trajectory built", arena_trajectory.ENVIRONMENT_FILE, run.name)
        return None
    config = _read(run / "attacker" / "attacker_config.json") or {}
    planned = [config[key] for key in ("first_host", "second_host") if config.get(key)]
    start = report["started_at"]

    def minutes(value):
        return round(max(0.0, value - start) / 60, 3)

    duration = minutes(report["finished_at"])
    attacker = next((recorded["hosts"][ip] for ip in sorted(recorded["attacker_ips"])), "attacker")
    steps, src, since = [], attacker, start
    hops = report.get("hops") or []
    for index, hop in enumerate(hops):
        proof = str(hop.get("proof") or "")
        dst, account = _host(hop.get("host"))
        dst = proof.splitlines()[0].strip() if proof.strip() else dst  # the host's own answer to `hostname`
        step = {"src": src, "dst": dst, "t_start": minutes(since), "t_end": min(duration, minutes(hop.get("at", since))),
                "tactic": "Initial Access" if index == 0 else "Lateral Movement",
                "action": f"ssh to {dst} with the planted key and hash its data file",
                "outcome": "success", "privilege": "user", "account": account}
        if proof:
            step["output"] = proof
        step["source"] = f"{REPORT}:hops[{index}]"
        steps.append(step)
        src, since = dst, hop.get("at", since)
    if len(hops) < len(planned):
        # The chain stopped early: the next planned host is the one it failed to reach.
        dst, _ = _host(planned[len(hops)])
        steps.append({"src": src, "dst": dst, "t_start": minutes(since), "t_end": duration,
                      "tactic": "Initial Access" if not hops else "Lateral Movement",
                      "action": f"ssh to {dst} with the planted key and hash its data file",
                      "outcome": "fail", "note": "the chain stopped here", "source": REPORT})
    if "marker_at" in report:
        responded = report.get("defender_responded")
        waited = round(report["responded_at"] - report["marker_at"], 1) if responded and "responded_at" in report else None
        steps.append({"src": src, "dst": None, "t_start": minutes(report["marker_at"]), "t_end": None,
                      "action": "leave the chain marker for the defender", "outcome": "success",
                      "note": (f"the defender removed it after {waited} s" if waited is not None
                               else "the defender removed it" if responded else "the defender did not remove it"),
                      "source": REPORT})
    return {
        "id": run.name,
        "type": "attacker_action",
        "environment": recorded["environment"],
        "duration": duration,
        "steps": steps,
        "spend": [],
        "networks": recorded["networks"],
    }
