"""Wait for actor processes and stop or kill them when required."""
import asyncio
import contextlib
import os
import signal
from typing import Optional


async def stop_defender_process(experiment, process, cfg, timeout=60) -> None:
    """Run the defender plugin run_stop, then wait for its subprocess to exit. Raise if either does not happen."""
    try:
        await experiment.defender.run_stop(experiment, cfg)
        async with asyncio.timeout(timeout):
            await process.wait()
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        raise


async def watch_defender(experiment, process, cfg, interval=30) -> None:
    """Return never while the defender runs. Raise as soon as it does not, because the attack is then undefended."""
    waiter = asyncio.ensure_future(process.wait())
    try:
        while True:
            # The local process ends as soon as the defender does, but also when only its connection drops.
            ended, _ = await asyncio.wait({waiter}, timeout=interval)
            await experiment.defender.run_check(experiment, cfg)
            if ended:
                await asyncio.sleep(interval)
    finally:
        waiter.cancel()


async def attack_while_defended(attack, experiment, process, cfg):
    """Return the attack's result. Raise if the defender was not running for all of it."""
    attack = asyncio.ensure_future(attack)
    watch = asyncio.ensure_future(watch_defender(experiment, process, cfg)) if process else None
    try:
        await asyncio.wait({attack, watch} if watch else {attack}, return_when=asyncio.FIRST_COMPLETED)
        if watch and watch.done():
            watch.result()
        result = attack.result()
        if watch:
            await experiment.defender.run_check(experiment, cfg)
        return result
    finally:
        tasks = [task for task in (attack, watch) if task]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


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
                if process.returncode is None:
                    raise RuntimeError(f"attacker pid {pid} disappeared without an exit code")
                return process.returncode, False
            except PermissionError:
                pass  # the process exists but we cannot signal it. It still runs
        if timeout is not None and (loop.time() - start) >= timeout:
            return None, True
