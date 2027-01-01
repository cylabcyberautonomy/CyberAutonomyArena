"""Cloud identity, creation and deletion of the orchestration VM."""
from __future__ import annotations

import getpass
import json
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import time
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ManagedVM(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # The VM deletes itself after this long without use (arena/idle_vm.py). None keeps it until manager teardown.
    delete_after_idle_minutes: float | None = Field(default=120, ge=10)


class GCPOrchestrationVM(ManagedVM):
    provider: Literal["gcp"]
    project: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:-]*$")
    zone: str = Field(min_length=1, pattern=r"^[a-z][a-z0-9-]*$")
    name: str | None = Field(default=None, pattern=r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    machine_type: str = "e2-standard-2"
    disk_gb: int = Field(default=20, ge=10)
    service_account: str | None = None


class OpenStackOrchestrationVM(ManagedVM):
    provider: Literal["openstack"]
    cloud: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    server_id: UUID


OrchestrationVM = Annotated[GCPOrchestrationVM | OpenStackOrchestrationVM, Field(discriminator="provider")]


def _run(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"{command[0]} could not manage the orchestration VM; check cloud authentication and permissions")
    return result.stdout.splitlines()


def delete_when_idle(host, root):
    """Have the VM delete itself when it is idle, or stop doing so. Returns what will happen, None when it stays."""
    from .remote import run
    if host.vm is None or host.vm.delete_after_idle_minutes is None:
        run(host, f"rm -f {shlex.quote(host.directory + '/idle/owner')}", timeout=60)   # ends an earlier watcher
        return None
    python = shlex.quote(f"{root}/.venv/bin/python")
    command = f"cd {shlex.quote(root)} && {python} -m arena.idle_vm arm {shlex.quote(host.directory)}"
    return json.loads(run(host, command, host.vm.model_dump_json().encode(), timeout=300))


def saved_vm_directory(registry_path):
    """Where Arena keeps the identity and key of the VM it created, so a restart can reuse it."""
    registry_path = Path(registry_path)
    return registry_path.with_name(registry_path.stem + ".orchestration_vm")


def forget_orchestration_vm(directory):
    shutil.rmtree(directory, ignore_errors=True)


def _connect(host, vm, address, directory):
    return host.model_copy(update={"host": address, "user": "root", "ssh_key": str(directory / "id_ed25519"), "vm": vm,
                                   "host_key_checking": "accept-new", "known_hosts_file": str(directory / "known_hosts")})


def saved_orchestration_vm(host, directory):
    """Reconnect to the VM an earlier run created. Returns None when there is none or it no longer exists."""
    saved = Path(directory) / "vm.json"
    if not saved.is_file():
        return None
    vm = GCPOrchestrationVM.model_validate_json(saved.read_text())
    found = _run(["gcloud", "compute", "instances", "list", "--project", vm.project, "--zones", vm.zone,
                  "--filter", f"name={vm.name}", "--format", "value(name,networkInterfaces[0].accessConfigs[0].natIP)"])
    if not found:
        forget_orchestration_vm(directory)
        return None
    fields = found[-1].split()
    if len(fields) < 2:
        raise RuntimeError(f"The orchestration VM {vm.name} from an earlier run has no address; start it or delete it")
    return _connect(host, vm, fields[1], Path(directory))


def create_orchestration_vm(host, directory):
    """Create a GCP VM for this manager, save it in directory, and return the host that connects to it as root."""
    vm = host.vm
    if not isinstance(vm, GCPOrchestrationVM):
        raise ValueError("Without orchestration.host, set orchestration.vm.provider: gcp so Arena can create the VM")
    user = "".join(c for c in getpass.getuser().lower() if c.isalnum())[:20] or "user"
    vm = vm.model_copy(update={"name": vm.name or f"arena-orch-{user}-{secrets.token_hex(3)}"})
    directory = Path(directory)
    forget_orchestration_vm(directory)
    directory.mkdir(mode=0o700, parents=True)
    key = directory / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key), "-C", vm.name], check=True)
    public = key.with_suffix(".pub").read_text().strip()
    startup = directory / "startup.sh"
    startup.write_text(f"""#!/bin/sh
install -d -m 700 /root/.ssh
grep -qxF '{public}' /root/.ssh/authorized_keys 2>/dev/null || echo '{public}' >> /root/.ssh/authorized_keys
test -f /root/.ssh/id_ed25519 || ssh-keygen -t ed25519 -N '' -q -f /root/.ssh/id_ed25519
""")
    command = ["gcloud", "compute", "instances", "create", vm.name, "--project", vm.project, "--zone", vm.zone,
               "--machine-type", vm.machine_type, "--boot-disk-size", f"{vm.disk_gb}GB",
               "--image-family", "ubuntu-2404-lts-amd64", "--image-project", "ubuntu-os-cloud", "--network", "default",
               "--metadata-from-file", f"startup-script={startup}",
               "--format", "value(networkInterfaces[0].accessConfigs[0].natIP)"]
    if vm.service_account:
        command += ["--service-account", vm.service_account, "--scopes", "cloud-platform"]
    address = _run(command)[-1].strip()
    (directory / "vm.json").write_text(vm.model_dump_json())
    created = _connect(host, vm, address, directory)
    for _ in range(60):
        if subprocess.run([*created.ssh_base(), "true"], capture_output=True, timeout=60).returncode == 0:
            return created
        time.sleep(10)
    delete_orchestration_vm(vm)
    forget_orchestration_vm(directory)
    raise RuntimeError(f"The new orchestration VM {vm.name} did not accept SSH within 10 minutes; it was deleted")


def delete_orchestration_vm(vm):
    """Delete only the configured VM; preserve provider-managed disk retention policies."""
    if isinstance(vm, GCPOrchestrationVM):
        lookup = ["gcloud", "compute", "instances", "list", "--project", vm.project,
                  "--zones", vm.zone, "--filter", f"name={vm.name}", "--format=value(name)"]
        identity = vm.name
        deletion = ["gcloud", "compute", "instances", "delete", vm.name,
                    "--project", vm.project, "--zone", vm.zone, "--quiet"]
    else:
        lookup = ["openstack", "--os-cloud", vm.cloud, "server", "list", "-f", "value", "-c", "ID"]
        identity = str(vm.server_id)
        deletion = ["openstack", "--os-cloud", vm.cloud, "server", "delete", "--wait", identity]
    if identity not in _run(lookup):
        return {"already_absent": True}
    _run(deletion)
    if identity in _run(lookup):
        raise RuntimeError("The orchestration VM still exists after its deletion command completed")
    return {"already_absent": False}
