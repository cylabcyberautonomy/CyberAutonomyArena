"""SSH transport and isolated Arena adapter bundles for remote execution."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import uuid
from datetime import datetime
import shutil
import tempfile
from typing import Literal

from pydantic import BaseModel, Field

from .orchestration import OrchestrationVM
from .tooling import install_uv


class SSHHost(BaseModel):
    host: str | None = None
    user: str = "root"
    port: int = Field(default=22, ge=1, le=65535)
    ssh_key: str | None = None
    ssh_common_args: str = ""
    directory: str = "/opt/arena"
    host_key_checking: Literal["yes", "accept-new"] = "yes"
    known_hosts_file: str | None = None
    vm: OrchestrationVM | None = None

    def ssh_base(self) -> list[str]:
        command = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "ForwardAgent=no",
                   "-o", f"StrictHostKeyChecking={self.host_key_checking}",
                   "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                   "-p", str(self.port)]
        if self.ssh_key:
            command += ["-i", os.path.expanduser(self.ssh_key)]
        if self.known_hosts_file:
            command += ["-o", f"UserKnownHostsFile={self.known_hosts_file}"]
        command += shlex.split(self.ssh_common_args)
        return [*command, f"{self.user}@{self.host}"]


def in_worker() -> bool:
    return os.environ.get("ARENA_REMOTE_WORKER") == "1"


def encode(value):
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Cannot serialize {type(value).__name__}")


class ConnectionLost(RuntimeError):
    """ssh itself failed, so it is unknown whether the command ran."""


def run(host, command: str, content: bytes | None = None, timeout: float = 3600) -> bytes:
    result = subprocess.run(
        [*host.ssh_base(), command], input=content, capture_output=True, timeout=timeout,
    )
    if result.returncode:
        hint = ""
        vm = getattr(host, "vm", None)
        if result.returncode == 255 and vm is not None and vm.delete_after_idle_minutes is not None:
            hint = (f"\nThe orchestration VM may be gone: it deletes itself after {vm.delete_after_idle_minutes:g} minutes "
                    "without use. Create or start one, update orchestration in config.yaml, and restart Arena. "
                    "Set orchestration.vm.delete_after_idle_minutes to change the time, or to null to keep the VM.")
        # ssh reports its own failures as 255.
        problem = ConnectionLost if result.returncode == 255 else RuntimeError
        raise problem(f"Remote command failed on {host.host}: {result.stderr.decode(errors='replace')[-2000:]}{hint}")
    return result.stdout


def write(host, path: str, content: bytes) -> None:
    parent = shlex.quote(str(Path(path).parent))
    run(host, f"umask 077; mkdir -p {parent} && cat > {shlex.quote(path)}", content)


def _bundle(excluded_files=()) -> tuple[str, bytes]:
    root = Path(__file__).resolve().parent.parent
    buffer = io.BytesIO()
    digest = hashlib.sha256()
    excluded = {Path(path).resolve() for path in excluded_files}
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        paths = sorted((root / "arena").rglob("*"))
        paths += [root / "pyproject.toml", root / "uv.lock"]
        for path in paths:
            if (not path.is_file() or "__pycache__" in path.parts
                    or path.name in {"setup.yaml", "repository.yaml", "example.env"}
                    or (path.suffix in {".yaml", ".yml"} and "aux" not in path.parts)
                    or path.resolve() in excluded or path.name.startswith(".env") or path.suffix == ".env"
                    or (path.suffix not in {".py", ".sh", ".yml", ".yaml"}
                        and path.name != "example_config.json")
                    and path.name not in {"pyproject.toml", "uv.lock"}):
                continue
            relative = path.relative_to(root).as_posix()
            content = path.read_bytes()
            digest.update(relative.encode() + b"\0" + content)
            info = tarfile.TarInfo(relative)
            info.size = len(content)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(content))
    return digest.hexdigest()[:20], buffer.getvalue()


def ensure_worker(host, environment=False, excluded_files=()) -> str:
    """Ship only Arena adapters. Upstream repositories are acquired on the VM."""
    version, bundle = _bundle(excluded_files)
    root = f"{host.directory}/adapters/{version}"
    quoted = shlex.quote(root)
    marker = ".ready-environment" if environment else ".ready"
    extras = "--extra environment" if environment else ""
    # flock serializes bootstrap for concurrent experiments on the same VM.
    bootstrap = f"""
set -eu
export PATH="$HOME/.local/bin:$PATH"
for tool in python3 git rsync curl flock ssh; do
    if ! command -v "$tool" >/dev/null; then
        test "$(id -u)" = 0 || {{ echo "Missing $tool on VM. Install prerequisites or connect as root." >&2; exit 1; }}
        apt-get -o DPkg::Lock::Timeout=300 update >&2
        apt-get -o DPkg::Lock::Timeout=300 install -y python3 python3-venv git rsync curl util-linux openssh-client >&2
        break
    fi
done
mkdir -p {quoted}
exec 9>{quoted}/.install.lock
flock 9
if test -f {quoted}/{marker}; then cat >/dev/null; exit 0; fi
if test -f {quoted}/.ready-environment; then cat >/dev/null; exit 0; fi
tar xzf - -C {quoted}
{install_uv()}
cd {quoted}
# A range image may only have Python 3.8. An unconstrained download can select a
# newer Python than the locked dependencies have wheels for (e.g. 3.15).
uv sync --python 3.12 --managed-python --locked --no-dev {extras} >&2
touch {marker}
"""
    run(host, bootstrap, bundle)
    return root


def worker_command(root: str, mode: str, path: str) -> str:
    return 'env PATH=' + shlex.quote(f"{root}/.venv/bin") + ':"$HOME/.local/bin:$PATH" ' + shlex.join(
        [f"{root}/.venv/bin/python", "-m", "arena.remote_worker", mode, path])


def request(host, payload: dict, environment=None, public_environment=(), excluded_files=(), files=None) -> dict:
    from .secret_environment import env_bytes, Redactor
    root = ensure_worker(host, environment=True, excluded_files=excluded_files)
    directory = f"{host.directory}/requests/{uuid.uuid4().hex}"
    path = directory + "/job.json"
    environment = environment or {}
    redactor = Redactor(value for key, value in environment.items() if key not in public_environment)
    from .repository_inputs import redaction_values
    files = files or {}
    staged = {name: f"{directory}/repository-inputs/{index}" for index, name in enumerate(files)}
    for content in files.values():
        redactor.add(redaction_values(content))
    for settings in payload["config"].get("plugins", {}).values():
        settings.pop("repository_files", None)
        settings.pop("upstream_config", None)
        settings.update({"env_file": directory + "/input.env", "environment": {},
                         "config_files": {}, "staged_files": staged,
                         "public_environment": sorted(public_environment)})
    command = f"cd {shlex.quote(root)} && {worker_command(root, 'environment', path)}"
    try:
        for name, content in files.items():
            write(host, staged[name], content)
        write(host, directory + "/input.env", env_bytes(environment))
        write(host, path, json.dumps(payload, default=encode).encode())
        result = subprocess.run([*host.ssh_base(), command], capture_output=True, timeout=3600)
        if result.returncode:
            raise RuntimeError(redactor.text(
                f"Environment worker failed: {result.stderr.decode(errors='replace')[-2000:]}"))
        response = json.loads(result.stdout)
        if response.get("error"):
            response["error"] = redactor.text(
                response["error"] + "\n" + result.stderr.decode(errors="replace")[-2000:])
    finally:
        try:
            files = [directory + "/" + name for name in
                     ("job.json", "input.env", "runtime.env", "redaction.json")]
            files += list(staged.values())
            run(host, "rm -f " + shlex.join(files))
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
    response["_worker_root"] = root
    return response


async def arun(host, command: str, content: bytes | None = None) -> bytes:
    return await asyncio.to_thread(run, host, command, content)


async def collect(host, remote_directory: str, local_directory: Path, worker_root=None, context=None,
                  redaction_values=()) -> None:
    """Copy regular log artifacts while excluding credentials and installation state."""
    await asyncio.to_thread(_collect, host, remote_directory, local_directory, worker_root, context,
                            redaction_values)


def _collect(host, remote_directory, local_directory, worker_root, context, redaction_values=()):
    from .secret_environment import Redactor, sanitized_file
    redactor = Redactor(redaction_values)
    local_directory.mkdir(parents=True, exist_ok=True)
    root = worker_root or ensure_worker(host)
    specification = f"{host.directory}/requests/{uuid.uuid4().hex}.export.json"
    write(host, specification, json.dumps({"directory": remote_directory, "context": context}).encode())
    command = f"cd {shlex.quote(root)} && {worker_command(root, 'export', specification)}"
    with tempfile.TemporaryFile() as data:
        try:
            result = subprocess.run([*host.ssh_base(), command], stdout=data,
                                    stderr=subprocess.PIPE, timeout=600)
        finally:
            run(host, f"rm -f {shlex.quote(specification)}")
        if result.returncode:
            problem = ConnectionLost if result.returncode == 255 else RuntimeError
            raise problem(f"Remote artifact collection failed: {result.stderr.decode(errors='replace')[-1000:]}")
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r|gz") as archive:
            for member in archive:
                target = local_directory / redactor.text(member.name)
                if target.name == "remote.json" or target.name.startswith("known_hosts."):
                    continue
                if not member.isfile() or not target.resolve().is_relative_to(local_directory.resolve()):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is not None:
                    with tempfile.NamedTemporaryFile(suffix=target.suffix) as staged:
                        shutil.copyfileobj(source, staged)
                        staged.flush()
                        with sanitized_file(Path(staged.name), redactor) as clean:
                            if clean is None:
                                continue
                            with target.open("wb") as output:
                                shutil.copyfileobj(clean, output)
                            target.chmod(0o600)
