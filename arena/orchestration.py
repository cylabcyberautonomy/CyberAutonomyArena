"""Cloud identity and deletion of an explicitly managed orchestration VM."""
from __future__ import annotations

import subprocess
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class GCPOrchestrationVM(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["gcp"]
    project: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:-]*$")
    zone: str = Field(min_length=1, pattern=r"^[a-z][a-z0-9-]*$")
    name: str = Field(pattern=r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class OpenStackOrchestrationVM(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["openstack"]
    cloud: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    server_id: UUID


OrchestrationVM = Annotated[GCPOrchestrationVM | OpenStackOrchestrationVM, Field(discriminator="provider")]


def _run(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"{command[0]} could not manage the orchestration VM; check cloud authentication and permissions")
    return result.stdout.splitlines()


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
