"""Runs on the orchestration VM and removes it once nobody uses it.

The VM decides by itself, so it also goes away when the manager's computer is off or the manager crashed.
It counts as in use while any manager's range exists on it, while Arena sends it requests, or while a person is logged in.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
import uuid

from pydantic import TypeAdapter

from .orchestration import GCPOrchestrationVM, OrchestrationVM

CHECK_SECONDS = 60
RETRY_SECONDS = 3600
GCP_METADATA = "http://metadata.google.internal/computeMetadata/v1/"
OPENSTACK_METADATA = "http://169.254.169.254/openstack/latest/meta_data.json"


class WrongMachine(Exception):
    """The configured identity belongs to another machine than this one."""


def _http(url, method="GET", headers=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode()


def _metadata(path):
    return _http(GCP_METADATA + path, headers={"Metadata-Flavor": "Google"}).strip()


def _gcp(vm, method, suffix="", body=None):
    token = json.loads(_metadata("instance/service-accounts/default/token"))["access_token"]
    url = f"https://compute.googleapis.com/compute/v1/projects/{vm.project}/zones/{vm.zone}/instances/{vm.name}{suffix}"
    return json.loads(_http(url, method, {"Authorization": f"Bearer {token}"}, body))


def _openstack(vm, *arguments):
    program = Path(sys.executable).with_name("openstack")
    result = subprocess.run([str(program), "--os-cloud", vm.cloud, "server", *arguments, str(vm.server_id)],
                            capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"openstack server {arguments[0]} failed: {result.stderr.strip()[-300:]}")


def check_identity(vm):
    """Raise WrongMachine when the configured identity is another machine than this one."""
    if isinstance(vm, GCPOrchestrationVM):
        actual = (_metadata("project/project-id"), _metadata("instance/zone").rsplit("/", 1)[-1], _metadata("instance/name"))
        wanted = (vm.project, vm.zone, vm.name)
    else:
        actual, wanted = json.loads(_http(OPENSTACK_METADATA))["uuid"], str(vm.server_id)
    if actual != wanted:
        raise WrongMachine(f"orchestration.vm names {wanted}, but orchestration.host connects to {actual}. "
                           "Correct one of them in config.yaml, or Arena could delete the wrong VM")


def check_deletion(vm):
    """Raise unless this VM may delete itself."""
    if isinstance(vm, GCPOrchestrationVM):
        permission = "compute.instances.delete"
        if permission not in _gcp(vm, "POST", "/testIamPermissions", {"permissions": [permission]}).get("permissions", []):
            raise RuntimeError(f"its service account lacks {permission}")
    else:
        _openstack(vm, "show")


def delete(vm):
    check_identity(vm)
    if isinstance(vm, GCPOrchestrationVM):
        _gcp(vm, "DELETE")
    else:
        _openstack(vm, "delete")


def _privileged(*command):
    return list(command) if os.geteuid() == 0 else ["sudo", "-n", *command]


def power_off():
    subprocess.run(_privileged("shutdown", "-h", "now"), check=True, capture_output=True, timeout=60)


def existing_ranges(directory: Path) -> list[str]:
    """Experiments, of any manager, whose range was started and not yet completely torn down."""
    found = []
    for record in sorted((directory / "output").glob("*/orchestration/operations.jsonl")):
        exists = False
        try:
            for line in record.read_text().splitlines():
                item = json.loads(line)
                if item["operation"] == "provision" and item["state"] == "started":
                    exists = True
                elif item["operation"] == "teardown" and item["state"] == "completed":
                    exists = False
        except (ValueError, KeyError, OSError):
            exists = True   # unreadable: keep the VM rather than abandon a range
        if exists:
            found.append(record.parent.parent.name)
    return found


def in_use(directory: Path) -> str | None:
    """Why this VM must stay, or None."""
    if ranges := existing_ranges(directory):
        return f"these ranges still exist: {', '.join(ranges)}"
    if subprocess.run(["who"], capture_output=True, text=True, timeout=30).stdout.strip():
        return "someone is logged in"
    return None


def last_activity(directory: Path) -> float:
    """Changes whenever Arena sends a request to this VM."""
    requests = directory / "requests"
    return requests.stat().st_mtime if requests.exists() else 0


def watch(directory: Path, vm, owner: str, check=CHECK_SECONDS, retry=RETRY_SECONDS):
    """Remove the VM after it was idle for the whole period. Ends when a manager arms or disarms the VM again."""
    # Only time that this process saw pass counts, so a clock change or a suspended VM cannot end the period early.
    period = vm.delete_after_idle_minutes * 60
    idle_since, activity, reason = time.monotonic(), last_activity(directory), None
    while True:
        time.sleep(check)
        marker = directory / "idle" / "owner"
        if not marker.exists() or marker.read_text() != owner:
            return
        try:
            now, latest = in_use(directory), last_activity(directory)
        except Exception as error:   # keep the VM when its use is unknown
            now, latest = f"its use could not be checked: {error}", activity
        if now != reason:
            print(f"{time.ctime()}: {'in use, ' + now if now else 'idle'}", flush=True)
            reason = now
        if now or latest != activity:
            idle_since, activity = time.monotonic(), latest
        elif time.monotonic() - idle_since >= period:
            print(f"{time.ctime()}: idle for {vm.delete_after_idle_minutes:g} minutes, deleting this VM", flush=True)
            for name, action in (("deletion", lambda: delete(vm)), ("power-off", power_off)):
                try:
                    action()
                    print(f"{time.ctime()}: {name} accepted", flush=True)
                    break
                except Exception as error:
                    print(f"{time.ctime()}: {name} failed: {error}", flush=True)
            time.sleep(retry)   # normally the machine is gone long before this ends


def arm(directory: Path, vm) -> dict:
    """Start watching and return what will happen when the VM is idle."""
    try:
        check_identity(vm)
        check_deletion(vm)
        answer = {"when_idle": "delete", "problem": None}
    except WrongMachine as error:
        raise SystemExit(str(error)) from error
    except Exception as error:
        problem = f"The VM cannot delete itself: {error}"
        can_stop = subprocess.run(_privileged("true"), capture_output=True, timeout=30).returncode == 0
        answer = {"when_idle": "power off" if can_stop else "nothing", "problem": problem}
    folder = directory / "idle"
    folder.mkdir(parents=True, exist_ok=True)
    owner = uuid.uuid4().hex
    (folder / "vm.json").write_text(vm.model_dump_json())
    (folder / "owner").write_text(owner)   # an earlier watcher sees this and ends
    with (folder / "watch.log").open("a") as log:
        subprocess.Popen([sys.executable, "-m", "arena.idle_vm", "watch", str(directory), owner],
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    return {**answer, "after_minutes": vm.delete_after_idle_minutes, "in_use": in_use(directory)}


def main():
    mode, directory = sys.argv[1], Path(sys.argv[2])
    adapter = TypeAdapter(OrchestrationVM)
    if mode == "arm":
        print(json.dumps(arm(directory, adapter.validate_json(sys.stdin.read()))))
    elif mode == "watch":
        watch(directory, adapter.validate_json((directory / "idle" / "vm.json").read_text()), sys.argv[3])
    else:
        raise ValueError(f"Unknown mode {mode!r}")


if __name__ == "__main__":
    main()
