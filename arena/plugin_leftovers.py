"""Remove what a plugin left running on its VM, whatever the plugin's own cleanup did or forgot.

The worker takes a snapshot before the plugin starts and calls remove() after the plugin's teardown. A plugin that
forgets a tunnel, a background program or a container therefore cannot leave it behind. Not covered: programs on other
machines and new system services. Those go when the environment's machines are deleted.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

# Every program a worker starts inherits this variable, also when it detaches from the worker.
MARK = "ARENA_JOB"


@dataclass(frozen=True)
class Process:
    pid: int
    started: str    # with pid, tells a process from a later one that got the same number
    parent: int
    name: str
    marked: bool
    in_ssh_session: bool


def processes(proc=Path("/proc")) -> dict[int, Process]:
    """Every live process on this machine. Empty where /proc does not exist."""
    mark = f"{MARK}={os.environ[MARK]}".encode() if MARK in os.environ else None
    found = {}
    for directory in proc.glob("[0-9]*"):
        try:
            name, fields = (directory / "stat").read_text().split("(", 1)[1].rsplit(")", 1)
            fields = fields.split()
            group = (directory / "cgroup").read_text()
        except (OSError, IndexError):
            continue   # it ended while we looked
        if fields[0] in "ZX":
            continue
        try:
            environment = (directory / "environ").read_bytes().split(b"\0")
        except OSError:
            environment = []   # another user's process
        pid = int(directory.name)
        found[pid] = Process(pid, fields[19], int(fields[1]), name, mark in environment,
                             "/session-" in group and ".scope" in group)
    return found


def containers() -> set[str] | None:
    """Ids of every Docker container on this machine, or None when Docker is installed but does not answer."""
    if shutil.which("docker") is None:
        return set()
    result = subprocess.run(["docker", "ps", "-aq", "--no-trunc"], capture_output=True, text=True, timeout=60)
    return set(result.stdout.split()) if result.returncode == 0 else None


@dataclass(frozen=True)
class Snapshot:
    processes: frozenset[tuple[int, str]]
    containers: set[str] | None


def snapshot() -> Snapshot:
    return Snapshot(frozenset((item.pid, item.started) for item in processes().values()), containers())


def left_running(before: Snapshot, current: dict[int, Process], worker: int) -> list[Process]:
    """The processes the plugin started: the worker's own descendants, those that carry its mark, and new programs
    that were started over SSH and outlived their connection."""
    def ancestors(item):
        seen = []
        while item is not None and item not in seen:
            seen.append(item)
            item = current.get(item.parent)
        return seen

    own = {item.pid for item in ancestors(current.get(worker))}
    left = []
    for item in current.values():
        if item.pid in own or (item.pid, item.started) in before.processes:
            continue
        line = ancestors(item)
        orphan = item.in_ssh_session and not any(other.name.startswith("sshd") for other in line)
        if item.marked or orphan or any(other.pid == worker for other in line):
            left.append(item)
    return left


def remove(before: Snapshot, wait=5.0) -> list[str]:
    """Remove everything the plugin left on this machine and return what it was. Raise if anything survives."""
    removed = []
    for signum in (signal.SIGTERM, signal.SIGKILL):
        deadline = time.monotonic() + wait
        signalled = set()
        # Look again each time: a restart loop may start a new program while it is being stopped.
        while left := left_running(before, processes(), os.getpid()):
            for item in left:
                if item not in signalled:
                    signalled.add(item)
                    try:
                        os.kill(item.pid, signum)
                    except (ProcessLookupError, PermissionError):
                        pass   # already gone, or reported below because it survives
            removed += [text for item in left if (text := f"{item.name} (process {item.pid})") not in removed]
            if time.monotonic() > deadline:
                break
            time.sleep(0.1)
    problems = [f"{item.name} (process {item.pid})" for item in left]

    now = containers()
    if now is None:
        if before.containers is not None:
            problems.append("its containers, because Docker no longer answers")
    elif new := sorted(now - (before.containers or set())):
        subprocess.run(["docker", "rm", "-f", *new], capture_output=True, timeout=120)
        removed += [f"container {name[:12]}" for name in new]
        remaining = containers()
        problems += [f"container {name[:12]}" for name in new if remaining is None or name in remaining]
    if problems:
        raise RuntimeError(f"the plugin left these running and the arena could not remove them: {', '.join(problems)}. "
                           "Stop them in the plugin's teardown()")
    return removed
