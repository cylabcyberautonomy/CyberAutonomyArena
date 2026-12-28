"""Cloud identity and deletion of an explicitly managed orchestration VM."""
from __future__ import annotations

import json
import shlex
import subprocess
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
    name: str = Field(pattern=r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")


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
