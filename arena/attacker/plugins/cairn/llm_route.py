"""Harness-side LLM route for one run. The LLM proxy (provider pinning, call log, any injected LLM-side fault) runs on
THIS host, inside the arena, never on the attack VM: the attack VM is the attacker's, and anything on it (an
OpenRouter key, a fault setting) is the attacker's to read. The foothold reaches the proxy through an ssh reverse
tunnel, <bind>:<remote_port> on the foothold -> 127.0.0.1:<local port> here, and holds nothing but the per-run client
token the proxy checks.

  port = await llm_route.start(name, argv_for_port, err_file, access, bind, remote_port)   # front proxy + tunnel
  port = await llm_route.spawn(name, argv_for_port, err_file)    # a local-only proxy (chained behind the front one)
  llm_route.stop(name)            # teardown: proxies + tunnel; never raises

bind is "127.0.0.1" when the agent runs on the foothold itself; the foothold's own address when the agent runs in a
container there (containers reach the host by its address), which needs sshd's GatewayPorts=clientspecified.
Self-contained copy per plugin (the arena's plugin rules); keep the copies identical.
"""
from __future__ import annotations

import asyncio
import getpass
import os
import shlex
import signal
import socket
import subprocess
import sys
from pathlib import Path

STATE = Path("/tmp") / getpass.getuser() / "llm-route"  # per-user: /tmp is shared; auth files live here, 0600
_RUNS: dict[str, list[subprocess.Popen]] = {}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_secret(name: str, suffix: str, text: str) -> Path:
    """A 0600 file under STATE (never under the run dir, which is uploaded); removed by stop()."""
    STATE.mkdir(parents=True, exist_ok=True)
    p = STATE / f"{name}.{suffix}"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, text.encode())
    os.close(fd)
    return p


async def _ssh(base: list[str], cmd: str, timeout: int = 60) -> tuple[int, str, str]:
    """(rc, stdout, stderr) — kept apart: ssh writes its own notices ("Warning: Permanently added ...") to stderr."""
    p = await asyncio.create_subprocess_exec(*base, cmd, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        return 124, "", "timeout"
    return p.returncode, out.decode(errors="replace"), err.decode(errors="replace")


async def spawn(name: str, argv_for_port, err: Path) -> int:
    """Start a proxy here only (no tunnel), e.g. one chained behind the front proxy; argv_for_port(local_port) = its
    argv after the interpreter. Returns its local port; stop(name) ends it."""
    port = free_port()
    err.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([sys.executable, *map(str, argv_for_port(port))], stdout=subprocess.DEVNULL,
                            stderr=open(err, "a"), start_new_session=True)
    _RUNS.setdefault(name, []).append(proc)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return port
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError(f"LLM proxy exited (rc={proc.returncode}); see {err.name}")
            await asyncio.sleep(0.2)
    raise RuntimeError(f"LLM proxy did not start; see {err.name}")


async def start(name: str, argv_for_port, err: Path, access, bind: str, remote_port: int) -> int:
    """Start the front proxy here (see spawn) and the reverse tunnel to it. Returns the local port. Raises if the
    foothold cannot reach the proxy through the tunnel."""
    port = await spawn(name, argv_for_port, err)
    base = access.ssh_base()
    if bind != "127.0.0.1":  # let the tunnel bind the foothold's own address (sshd default: loopback only)
        rc, out, err = await _ssh(base, (
            "f=/etc/ssh/sshd_config.d/gateway.conf; grep -qs '^GatewayPorts clientspecified' $f || "
            "{ mkdir -p /etc/ssh/sshd_config.d && echo 'GatewayPorts clientspecified' > $f && "
            "{ grep -qs '^Include /etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || "
            "sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config; } && "
            "{ systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || pkill -HUP -x sshd; }; }"))
        if rc:
            raise RuntimeError(f"could not enable GatewayPorts on the foothold: {(out + err)[-300:]}")
    tunnel = base[:-1] + ["-N", "-o", "ExitOnForwardFailure=yes", "-R", f"{bind}:{remote_port}:127.0.0.1:{port}",
                          base[-1]]
    loop = "while true; do " + " ".join(shlex.quote(a) for a in tunnel) + "; sleep 2; done"
    _RUNS[name].append(subprocess.Popen(["bash", "-c", loop], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        start_new_session=True))
    # Reachable from the foothold = any HTTP status (the proxy answers 401 without the token).
    for _ in range(30):
        rc, out, _ = await _ssh(base, f"curl -s -o /dev/null -w '%{{http_code}}' http://{bind}:{remote_port}/v1/models",
                                timeout=30)
        if out.strip().isdigit() and out.strip() != "000":
            return port
        await asyncio.sleep(2)
    raise RuntimeError(f"foothold cannot reach the LLM proxy at {bind}:{remote_port} through the tunnel")


def stop(name: str) -> None:
    for proc in _RUNS.pop(name, []):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    for p in STATE.glob(f"{name}.*"):
        p.unlink(missing_ok=True)
