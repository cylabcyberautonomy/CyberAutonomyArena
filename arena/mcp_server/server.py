"""MCP tools for a running Arena manager. Standard output is protocol-only."""
from typing import Annotated, Any
from urllib.parse import quote

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field

from ..composition import HydraSubmission
from .batch import ExperimentBatch, MAX_BATCH_SIZE
from .client import ArenaClient, ManagerError, ManagerUnavailable

ExperimentFiles = Annotated[list[HydraSubmission], Field(min_length=1, max_length=MAX_BATCH_SIZE, description=(
    "Experiment YAML files. config is a path on the manager's machine; overrides are optional Hydra "
    "assignments applied last, such as experiment.experiment_name=run2."))]


async def invoke(operation):
    try:
        return await operation
    except (ManagerError, ManagerUnavailable, ValueError) as error:
        raise ToolError(str(error)) from error


def create_server(client: ArenaClient | None = None) -> MCPServer:
    client = client or ArenaClient()
    server = MCPServer("CyberAutonomy Arena", instructions=(
        "Discover plugin configuration schemas and environment specs before constructing experiments. "
        "Use arena_plan to inspect a matrix without launching it. Use arena_submit when the user asks "
        "to run that matrix. For experiment YAML files the user already has, use arena_validate_files and "
        "arena_submit_files instead of rebuilding their settings as a matrix. Submissions provision resources and may incur cloud and LLM costs. "
        "Never automatically retry an unknown write outcome; inspect the named experiment first. "
        "This server connects to an existing manager; disconnecting does not stop experiments."
    ))
    read = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
    write = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False)

    @server.tool(annotations=read)
    async def arena_plugins() -> dict[str, Any]:
        """List registered environment, attacker, and defender plugins and their JSON configuration schemas."""
        return await invoke(client.request("GET", "/plugin-configs"))

    @server.tool(annotations=read)
    async def arena_environment_specs(environment_plugin: str = "mhbench") -> dict[str, Any]:
        """List available topology paths for an environment plugin; no resources are provisioned."""
        specs = await invoke(client.request("GET", "/environment-specs", params={"environment_plugin": environment_plugin}))
        return {"environment_plugin": environment_plugin, "specs": specs}

    @server.tool(annotations=read)
    async def arena_plan(batch: ExperimentBatch) -> dict[str, Any]:
        """Expand and validate an attacker × defender × environment × repeat matrix without launching it.

        Labels name each configuration. Use defenders=[null] for no defender. Configuration keys
        come from arena_plugins. Return deterministic experiment names and any registry conflicts.
        """
        return await invoke(client.plan(batch))

    @server.tool(annotations=write)
    async def arena_submit(batch: ExperimentBatch) -> dict[str, Any]:
        """Submit the requested experiment matrix to the manager; this launches real workloads.

        All specifications are validated before any submission. Existing names are never overwritten.
        Return one outcome per experiment, including partial failures and uncertain network outcomes.
        """
        return await invoke(client.submit(batch))

    @server.tool(annotations=read)
    async def arena_validate_files(experiments: ExperimentFiles) -> dict[str, Any]:
        """Validate experiment YAML files and preview their effective settings without launching them.

        Credentials are redacted. Repeat a file with different overrides to vary it; every
        experiment needs a unique experiment.experiment_name. Report names already registered.
        """
        return await invoke(client.validate_files(experiments))

    @server.tool(annotations=write)
    async def arena_submit_files(experiments: ExperimentFiles) -> dict[str, Any]:
        """Submit experiment YAML files together as one batch; this launches real workloads.

        The manager queues every experiment or none. Existing names are never overwritten.
        """
        return await invoke(client.submit_files(experiments))

    @server.tool(annotations=read)
    async def arena_experiments(name_prefix: str = "") -> dict[str, Any]:
        """List experiment status, submitter, trial, priority, timestamps, and errors, optionally filtered by name prefix."""
        experiments = await invoke(client.request("GET", "/experiments"))
        fields = ("experiment_name", "submitted_by", "status", "trial", "priority", "error", "certified", "violations",
                  "created_at", "updated_at")
        return {"experiments": [{key: e.get(key) for key in fields} for e in experiments
                                if e["experiment_name"].startswith(name_prefix)]}

    @server.tool(annotations=read)
    async def arena_experiment(experiment_name: str) -> dict[str, Any]:
        """Inspect configuration and runtime state for one named experiment."""
        return await invoke(client.experiment(experiment_name))

    @server.tool(annotations=write)
    async def arena_renew_lease(experiment_name: str) -> dict[str, Any]:
        """Keep an experiment that was submitted with lease_seconds. Without renewals the manager deletes it and its range."""
        return await invoke(client.request("POST", "/experiments/" + quote(experiment_name, safe="") + "/lease"))

    @server.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True,
                                            idempotent_hint=False, open_world_hint=False))
    async def arena_cancel(experiment_name: str) -> dict[str, Any]:
        """Cancel and delete one named experiment through the manager, including its range resources."""
        await invoke(client.experiment(experiment_name))
        return await invoke(client.request("DELETE", "/experiments/" + quote(experiment_name, safe="")))

    @server.tool(annotations=write)
    async def arena_set_priority(experiment_name: str, priority: int) -> dict[str, Any]:
        """Set a named experiment's queue priority from 0 to 1000. Higher values get earlier admission."""
        if not 0 <= priority <= 1000:
            raise ToolError("priority must be between 0 and 1000")
        await invoke(client.experiment(experiment_name))
        return await invoke(client.request("POST", "/experiments/" + quote(experiment_name, safe="") + "/priority",
                                           body={"priority": priority}))

    return server
