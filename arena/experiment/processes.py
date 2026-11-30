"""Wait for actor processes and stop or kill them when required."""
import asyncio
import os
import signal
from typing import Optional


async def stop_defender_process(experiment, process, cfg) -> None:
    """Run the defender plugin run_stop, then wait for its subprocess to exit."""
    await experiment.defender.run_stop(experiment, cfg)
    try:
        await process.wait()
    except Exception:
        pass


def force_kill_attacker(pid: Optional[int], exp_log) -> None:
    """Send a last-resort SIGKILL to an attacker that ignored SIGTERM, killing its process group if separate."""
    if not pid:
        return
    try:
        pgid = os.getpgid(pid)
    except ProcessLookupError:
        return
    except Exception:
        pgid = None
    if pgid is not None and pgid != os.getpgrp():
        try:
            os.killpg(pgid, signal.SIGKILL)
            exp_log.info("Force-killed attacker process group %d (SIGKILL)", pgid)
            return
        except ProcessLookupError:
            return
        except Exception:
            exp_log.exception("killpg(%s) failed; falling back to a pid-scoped SIGKILL", pgid)
    try:
        os.kill(pid, signal.SIGKILL)
        exp_log.info("Force-killed attacker pid %d (SIGKILL)", pid)
    except ProcessLookupError:
        pass


async def wait_attacker(process, pid, timeout, exp_log, name):
    """Wait for the attacker process, and also probe its pid so an out-of-band reap is caught in seconds.

    Returns (returncode, timed_out). On timeout returncode is None and the caller stops the process.
    timeout=None waits until the process is gone."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    waiter = asyncio.ensure_future(process.wait())
    while True:
        done, _ = await asyncio.wait({waiter}, timeout=120.0)
        if waiter in done:
            return waiter.result(), False
        if pid:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                waiter.cancel()
                rc = process.returncode
                if rc is None:
                    exp_log.info(
                        "[%s] Attacker pid %s already exited but process.wait() never "
                        "resolved — treating as a clean finish", name, pid,
                    )
                    rc = 0
                return rc, False
            except PermissionError:
                pass  # the process exists but we cannot signal it. It still runs
        if timeout is not None and (loop.time() - start) >= timeout:
            return None, True


async def docker_preflight() -> Optional[str]:
    """Return a reason if the local Docker daemon is not usable by this process, else None."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "info",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        _, stderr = await proc.communicate()
    except FileNotFoundError:
        return ("Docker CLI not found on PATH, but this attacker needs Docker to build/run "
                "its C2 container. Install Docker on the harness host.")
    if proc.returncode == 0:
        return None
    err = stderr.decode(errors="replace")
    if "permission denied" in err.lower() and "docker.sock" in err.lower():
        return ("This attacker needs Docker (for its C2 container), but the harness user cannot "
                "access the Docker daemon: permission denied on /var/run/docker.sock. Add the "
                "user to the 'docker' group and restart the manager: "
                "`sudo usermod -aG docker $USER` then log out/in (or restart the backend). "
                "To fix the already-running process without a restart: "
                "`sudo setfacl -m u:$USER:rw /var/run/docker.sock`.")
    last = next((l for l in reversed(err.splitlines()) if l.strip()), "").strip()
    return f"This attacker needs Docker, but the Docker daemon is not usable: {last or 'docker info failed'}"


def _proc_cmdline(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode("utf-8", "replace")
    except Exception:
        return ""


def _proc_ppid(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            data = f.read().decode("utf-8", "replace")
        # ppid is the 2nd whitespace-separated field after the final ')'.
        after = data[data.rfind(")") + 1:].split()
        return int(after[1])
    except Exception:
        return 0


def _has_gcp_ancestor(pid: int) -> bool:
    """True if `pid` or any ancestor cmdline references a GCP-backend config (the "config.gcp" stem)."""
    seen: set[int] = set()
    cur = pid
    for _ in range(64):
        if cur <= 1 or cur in seen:
            break
        seen.add(cur)
        if "config.gcp" in _proc_cmdline(cur):
            return True
        cur = _proc_ppid(cur)
    return False


async def _pgrep_f(pattern: str) -> list[int]:
    """Return the PIDs whose full cmdline matches `pattern` (like `pgrep -f`). Empty on error."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "pgrep", "-f", pattern,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await proc.communicate()
        pids = []
        for tok in out.decode("utf-8", "replace").split():
            try:
                pids.append(int(tok))
            except ValueError:
                pass
        return pids
    except Exception:
        return []
