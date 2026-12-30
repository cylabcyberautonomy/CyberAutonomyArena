"""Runs on the orchestration VM and deletes a range that exists for longer than max_range_hours.

A manager normally deletes its ranges. It cannot while its computer is off or its cloud login has expired, and the
range would then keep running. Deploying a range therefore leaves a private copy of the request on this VM, with a
deadline. After it, this VM runs the same teardown by itself.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
import uuid

from .remote import worker_command
from .secret_environment import private_write

CHECK_SECONDS = 60
RETRY_SECONDS = 3600
TEARDOWN_SECONDS = 7200


def _folder(directory: Path) -> Path:
    return directory / "range-limits"


def _record(directory: Path, name: str) -> Path:
    return _folder(directory) / hashlib.sha256(name.encode()).hexdigest()[:16]


def _copy_inputs(payload, target: Path):
    """Copy the files that payload names into target. Return payload with the copies' paths."""
    payload = json.loads(json.dumps(payload))
    for number, settings in enumerate(payload["config"].get("plugins", {}).values()):
        if settings.get("env_file"):
            # The worker removes a file of this name after use.
            copy = target / ("input.env" if number == 0 else f"input-{number}.env")
            private_write(copy, Path(settings["env_file"]).read_bytes())
            settings["env_file"] = str(copy)
        staged = {}
        for index, (name, source) in enumerate((settings.get("staged_files") or {}).items()):
            copy = target / "repository-inputs" / f"{number}-{index}"
            private_write(copy, Path(source).read_bytes())
            staged[name] = str(copy)
        if settings.get("staged_files") is not None:
            settings["staged_files"] = staged
    return payload


def keep(directory: Path, name: str, payload, hours: float | None):
    """Record how to delete a range, before it is deployed. A range submitted with teardown: false has no limit."""
    forget(directory, name)
    if hours is None or payload["metadata"]["experiment"].get("teardown") is False:
        return
    record = _record(directory, name)
    teardown = {key: payload.get(key) for key in ("plugin", "output_dir", "config", "metadata", "bastion_ip")}
    teardown = _copy_inputs({**teardown, "operation": "teardown", "arguments": {}}, record)
    # Last, because only a complete record has this file.
    private_write(record / "range.json", json.dumps({
        "name": name, "hours": hours, "deadline": time.time() + hours * 3600,
        "root": str(Path(__file__).resolve().parent.parent), "teardown": teardown}).encode())
    start_watcher(directory)


def forget(directory: Path, name: str):
    shutil.rmtree(_record(directory, name), ignore_errors=True)


def records(directory: Path) -> list[dict]:
    found = []
    for path in sorted(_folder(directory).glob("*/range.json")):
        try:
            found.append(json.loads(path.read_text()))
        except FileNotFoundError:
            pass   # this range was torn down just now
    return found


def start_watcher(directory: Path):
    """Start a watcher with this version of Arena. An earlier one ends when it sees the new owner."""
    folder, owner = _folder(directory), uuid.uuid4().hex
    private_write(folder / "owner", owner.encode())
    # The credentials of the plugin that is being deployed must not stay in a process that outlives it.
    environment = {key: os.environ[key] for key in ("HOME", "PATH", "USER", "LANG") if key in os.environ}
    with (folder / "watch.log").open("a") as log:
        subprocess.Popen([sys.executable, "-m", "arena.range_limit", str(directory), owner],
                         cwd=Path(__file__).resolve().parent.parent, env=environment,
                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)


def ensure_watcher(directory: Path):
    """Start a watcher if ranges need one and none runs, for example because this VM restarted."""
    if not records(directory):
        return
    with (_folder(directory) / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
    start_watcher(directory)


def delete(directory: Path, record):
    """Run the environment's normal teardown, which raises unless the cloud lists nothing afterwards."""
    request = directory / "requests" / uuid.uuid4().hex
    try:
        private_write(request / "job.json", json.dumps(_copy_inputs(record["teardown"], request)).encode())
        command = f"cd {shlex.quote(record['root'])} && {worker_command(record['root'], 'environment', str(request / 'job.json'))}"
        result = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=TEARDOWN_SECONDS)
        if result.returncode:
            raise RuntimeError(result.stderr.strip()[-500:])
        if error := json.loads(result.stdout).get("error"):
            raise RuntimeError(error)
    finally:
        shutil.rmtree(request, ignore_errors=True)


def watch(directory: Path, owner: str, check=CHECK_SECONDS, retry=RETRY_SECONDS):
    """Delete each range after its deadline, until another watcher takes over."""
    folder, wait_until = _folder(directory), {}
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        (folder / "pid").write_text(str(os.getpid()))
        while (folder / "owner").read_text() == owner:
            pause = check
            for record in records(directory):
                name = record["name"]
                remaining = max(record["deadline"], wait_until.get(name, 0)) - time.time()
                if remaining > 0:
                    pause = min(pause, remaining)
                    continue
                print(f"{time.ctime()}: deleting the range of {name}, which exists for more than "
                      f"{record['hours']:g} hours", flush=True)
                try:
                    delete(directory, record)
                    forget(directory, name)
                    print(f"{time.ctime()}: deleted the range of {name}", flush=True)
                except Exception as error:   # the other ranges still need their turn, and this one is tried again
                    wait_until[name] = time.time() + retry
                    print(f"{time.ctime()}: could not delete the range of {name}: {error}", flush=True)
            time.sleep(pause)


if __name__ == "__main__":
    os.umask(0o077)
    watch(Path(sys.argv[1]), sys.argv[2])
