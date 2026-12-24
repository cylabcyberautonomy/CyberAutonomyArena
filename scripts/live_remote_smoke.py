#!/usr/bin/env python3
"""Run one real defended experiment and verify remote execution, readiness, artifacts, and teardown.

Run on the same host/filesystem as the manager, from this checkout. No transports,
plugins, or cloud providers are mocked. This script provisions resources via the API.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from arena.submitter import SUBMITTER_HEADER, current_submitter


def api(base_url, method, path, payload=None, timeout=120, headers=None):
    request = Request(base_url.rstrip("/") + path, method=method,
                      data=json.dumps(payload).encode() if payload is not None else None,
                      headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"Manager returned HTTP {error.code} for {method} {path}") from error


def timestamp(value):
    if isinstance(value, (float, int)):
        return value
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def verify_milestones(experiment):
    if experiment.get("status") != "Finished":
        raise RuntimeError(f"Experiment did not finish successfully: {experiment.get('status')}")
    fields = ("environment_deploy_finished_at", "attacker_ready_at", "defender_ready_at",
              "defender_started_at", "attacker_started_at", "attacker_finished_at",
              "defender_finished_at", "teardown_finished_at")
    missing = [field for field in fields if experiment.get(field) is None]
    if missing:
        raise RuntimeError(f"Missing lifecycle evidence: {missing}")
    ordered = ("environment_deploy_finished_at", "attacker_ready_at", "defender_ready_at",
               "defender_started_at", "attacker_started_at", "attacker_finished_at", "teardown_finished_at")
    times = [timestamp(experiment[field]) for field in ordered]
    if times != sorted(times):
        raise RuntimeError("Lifecycle timestamps violate provisioning/readiness/run/teardown ordering")
    if experiment.get("environment_status") != "TornDown":
        raise RuntimeError("The environment did not acknowledge teardown")
    return {field: experiment[field] for field in fields}


def verify_artifacts(root, bundle_digest=None):
    evidence = {}
    for role in ("attacker", "defender"):
        directory = root / role
        for filename in ("execution_host.json", f"{role}_config.json", "worker.log", "remote.json"):
            if not (directory / filename).is_file():
                raise RuntimeError(f"Missing collected {role} artifact: {filename}")
        execution = json.loads((directory / "execution_host.json").read_text())
        remote = json.loads((directory / "remote.json").read_text())
        if execution.get("role") != role or not execution.get("hostname") or not execution.get("adapter_root"):
            raise RuntimeError(f"Invalid execution-host evidence for {role}")
        if bundle_digest and Path(execution["adapter_root"]).name != bundle_digest:
            raise RuntimeError(f"The {role} VM executed a different adapter bundle")
        evidence[role] = {**execution, "assigned_host": remote["host"]["host"]}
    path = root / "environment" / "orchestration" / "execution_host.json"
    if not path.is_file():
        raise RuntimeError("Missing collected orchestration-VM execution evidence")
    execution = json.loads(path.read_text())
    if execution.get("role") != "orchestration" or not execution.get("hostname"):
        raise RuntimeError("Invalid orchestration execution-host evidence")
    if bundle_digest and Path(execution.get("adapter_root", "")).name != bundle_digest:
        raise RuntimeError("The orchestration VM executed a different adapter bundle")
    evidence["orchestration"] = execution
    if len({item["hostname"] for item in evidence.values()}) != 3:
        raise RuntimeError("Orchestration, attacker, and defender must execute on three distinct VMs")
    return evidence


def verify_environment_operations(root):
    path = root / "environment/orchestration/operations.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    evidence = {}
    for operation in ("provision", "configure", "collect", "teardown"):
        events = [row for row in records if row["operation"] == operation]
        if (len(events) != 2 or [row["state"] for row in events] != ["started", "completed"]
                or events[0]["timestamp"] > events[1]["timestamp"]):
            raise RuntimeError(f"Remote environment operation lacks a successful receipt: {operation}")
        evidence[operation] = events[1]
    hosts = {row["hostname"] for row in evidence.values()}
    if len(hosts) != 1 or not next(iter(hosts)):
        raise RuntimeError("Environment operations did not execute on one identified orchestration VM")
    return evidence


def verify_defender_actions(root, payload):
    defender = payload.get("defender") or payload.get("defender_spec") or {}
    if defender.get("type") == "chain_monitor" or payload.get("defender_plugin") == "chain_monitor":
        chain = json.loads((root / "attacker/chain_report.json").read_text())
        responses = [json.loads(line) for line in (root / "defender/responses.jsonl").read_text().splitlines()]
        target = defender.get("target_host", "host1")
        if len(chain.get("hops", [])) != 2 or not chain.get("defender_responded"):
            raise RuntimeError("The attacker did not traverse both hosts and observe the defender response")
        if not any(row.get("host") == target and row.get("detected")
                   and row.get("action") == "remove_marker" for row in responses):
            raise RuntimeError("The defender did not record detection and response on the chain target")
        return {"traversed_hosts": [hop["host"] for hop in chain["hops"]],
                "defender_response_host": target, "response_observed_by_attacker": True}
    if defender.get("strategy") != "NaiveDecoyHost":
        return {}
    expected = int(defender.get("arsenal", {}).get("DeployDecoy", 0))
    if expected < 1:
        raise RuntimeError("The static-decoy smoke profile must request at least one decoy")
    path = root / "defender" / "perry_log.log"
    if not path.is_file():
        raise RuntimeError("Missing static-decoy action log")
    text = path.read_text()
    if any(marker in text for marker in ("DeployDecoy rejected", "DeployDecoy setup failed", "Action failed")):
        raise RuntimeError("The static defender recorded a failed action; inspect perry_log.log")
    addresses = sorted(set(re.findall(r"DeployDecoy -> box\s+ConfigureDecoy ip=([0-9.]+)", text)))
    if len(addresses) != expected:
        raise RuntimeError(f"Expected {expected} created decoys, found {len(addresses)} in the defender action log")
    return {"expected_decoys": expected, "created_decoy_addresses": addresses,
            "action_log": "defender/perry_log.log"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path, help="The active manager's Arena YAML configuration")
    parser.add_argument("--experiment", required=True, type=Path, help="JSON experiment with attacker and defender selected")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--timeout-seconds", type=float, default=3600)
    parser.add_argument("--poll-seconds", type=float, default=5)
    parser.add_argument("--report-dir", type=Path, default=Path("output/live-validation"))
    args = parser.parse_args()
    if args.timeout_seconds <= 0 or args.poll_seconds <= 0:
        parser.error("Timeout and polling interval must be positive")
    # Import only after parsing so --help works before installing project dependencies.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from arena.config import ExperimentManagerConfig
    import yaml
    cfg = ExperimentManagerConfig.model_validate(yaml.safe_load(args.config.read_text()))
    if cfg.orchestration is None:
        parser.error("The manager config must select an orchestration VM")
    payload = json.loads(args.experiment.read_text())
    if not (payload.get("defender_plugin") or payload.get("defender")):
        parser.error("The live test requires a defender")
    if not payload.get("attacker_plugin"):
        parser.error("The live test requires an attacker_plugin")
    name = "remote-smoke-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    payload.update(experiment_name=name, teardown=True, overwrite=False)
    root = Path(payload.get("output_dir") or cfg.output_dir).expanduser().resolve() / name
    from arena.remote import _bundle
    from arena.secret_environment import environment_files
    bundle_digest, _ = _bundle(environment_files(cfg))
    report = {"experiment_name": name, "adapter_bundle_digest": bundle_digest,
              "validation": "incomplete", "checks": {}}
    submitter = {SUBMITTER_HEADER: current_submitter()}   # stop here if unknown, before anything is created
    submitted = False
    exit_code = 1
    args.report_dir.mkdir(parents=True, exist_ok=True)
    try:
        submitted = True  # A timed-out POST may still have reached the manager.
        api(args.api_url, "POST", "/experiments", payload, headers=submitter)
        print(f"Submitted live experiment {name}", flush=True)
        deadline = time.monotonic() + args.timeout_seconds
        previous = None
        while time.monotonic() < deadline:
            experiment = api(args.api_url, "GET", "/experiments/" + quote(name, safe=""))
            state = experiment.get("status")
            if state != previous:
                print(f"{name}: {state}", flush=True)
                previous = state
            if state in {"Finished", "Error", "TimedOut", "ExperimentTimedOut", "Blocked"}:
                report["checks"]["milestones"] = verify_milestones(experiment)
                report["checks"]["execution_hosts"] = verify_artifacts(root, bundle_digest)
                report["checks"]["environment_operations"] = verify_environment_operations(root)
                report["checks"]["defender_actions"] = verify_defender_actions(root, payload)
                report["validation"] = "passed"
                exit_code = 0
                break
            time.sleep(args.poll_seconds)
        else:
            raise TimeoutError("Live smoke experiment exceeded its test deadline")
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = str(error) or type(error).__name__
        if submitted:
            try:
                api(args.api_url, "DELETE", "/experiments/" + quote(name, safe=""), timeout=1800)
                report["cleanup_requested"] = True
                # DELETE acknowledges only after the manager has removed the tracked range.
                report["cleanup_completed"] = True
            except Exception as cleanup_error:
                report["cleanup_error"] = str(cleanup_error)
    finally:
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        path = args.report_dir / f"{name}.json"
        path.write_text(json.dumps(report, indent=2))
        path.chmod(0o600)
        print(f"Live validation: {report['validation']}; report: {path}", flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
