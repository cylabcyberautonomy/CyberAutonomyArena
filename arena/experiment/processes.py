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
