# Run experiments through MCP

The Arena MCP server lets an assistant discover available plugins, build an experiment
matrix, submit it, and monitor or cancel named runs. It connects to the existing
Arena manager over HTTP. No dashboard is required.

The server uses the [official MCP Python SDK](https://py.sdk.modelcontextprotocol.io/).
It runs over stdio and does not start or shut down the manager. Closing a chat or
MCP connection leaves submitted experiments under the manager's control.

## Start the manager and connect a client

From the repository root, install the optional MCP dependencies:

```sh
uv sync --locked --extra mcp
```

Configure `config/config.yaml` as usual and start the manager in a separate terminal
or persistent service:

```sh
uv run uvicorn arena.main:app --host 127.0.0.1 --port 8000
```

The manager's startup/shutdown behavior is unchanged. Keep it running while experiments
are active. The MCP server should point at this trusted manager endpoint. Submitting
needs your `gcloud` login; the rest of the manager's HTTP API has no authentication.

To register the stdio bridge with the installed Codex CLI, replace `/absolute/path/to/CyberAutonomyArena`
with this checkout's path:

```sh
codex mcp add cyberautonomy-arena -- uv run --directory /absolute/path/to/CyberAutonomyArena --extra mcp python -m arena.mcp_server
```

For another manager address, supply it after the module name:

```sh
codex mcp add cyberautonomy-arena -- uv run --directory /absolute/path/to/CyberAutonomyArena --extra mcp python -m arena.mcp_server --api-url http://127.0.0.1:8000
```

`ARENA_API_URL` is also supported. See the [Codex MCP guide](https://developers.openai.com/codex/mcp)
for client configuration. This PR supplies the server; it does not modify personal client settings.
For another MCP host, configure the same `uv` command and argument list as a stdio server.

## Tools

| Tool | Purpose |
| --- | --- |
| `arena_plugins` | Discover every registered plugin and its runtime JSON schema, including plugins with no dashboard schema |
| `arena_environment_specs` | List available topology paths for an environment plugin |
| `arena_plan` | Expand the matrix, validate specifications against the manager, and report existing registry names; launches nothing |
| `arena_submit` | Validate the matrix, then submit experiments through the existing API |
| `arena_validate_files` | Validate experiment YAML files, preview their effective settings with credentials redacted, and report existing registry names; launches nothing |
| `arena_submit_files` | Submit experiment YAML files as one batch: all are queued or none are |
| `arena_experiments` | List status summaries, optionally filtered by name prefix |
| `arena_experiment` | Inspect the configuration and runtime state of a named experiment |
| `arena_set_priority` | Change a named experiment's queue priority |
| `arena_renew_lease` | Keep an experiment that was submitted with `lease_seconds` |
| `arena_cancel` | Cancel/delete a named experiment and request range cleanup through the manager |

For example, tell the assistant:

> Discover the available environments. Plan three trials of OpenShell using Claude
> and Codex against the small instrumented Equifax environment, with no defender.
> Use the prefix shell-comparison-v1.

After inspecting the plan, a request such as “Run those six experiments” authorizes
calling `arena_submit`. Use `arena_experiments` with the prefix to check their progress.
The assistant can also submit directly when the user has already specified and authorized the runs.

Experiments are submitted with your `gcloud` login on the machine running this server
([who is submitting](configuration.md#who-is-submitting)).

## Choose files or a matrix

Use `arena_validate_files` and `arena_submit_files` for experiments saved as YAML
([configuration](configuration.md)). Use `arena_plan` and `arena_submit` to compare many
combinations without writing a file for each. Both file tools take the same list:

```json
{
  "experiments": [
    {"config": "config/experiments/example_named_configs.yaml",
     "overrides": ["experiment.experiment_name=sonnet_run"]},
    {"config": "config/experiments/example_named_configs.yaml",
     "overrides": ["experiment.experiment_name=second_run",
                   "attacker.config.strategy.planning_llm=other-model"]}
  ]
}
```

Paths refer to files on the machine running the manager; relative paths resolve from the
manager's working directory. Each experiment needs a unique name, and `overwrite: true`
is rejected. A file submitted with `lease_seconds` is deleted unless `arena_renew_lease` is called in time, so leave
that out for a run that should outlive the chat. If the manager returns a server error or the connection drops, list
experiments before retrying.

## Matrix input and submission results

[examples/experiment_batch.json](../examples/experiment_batch.json) contains a six-run example.
Pass it as the `batch` argument to `arena_plan` or `arena_submit`. Discover real plugin
names, configuration fields, and topology paths from the manager before using it.

Each axis contains labeled choices. Every attacker is paired with every defender and
every environment for each trial. `defenders: [null]` means no defender. Omitted
`defenders` also defaults to no defender. Empty axes are rejected.

- Labels and the batch prefix use letters, digits, underscores, or hyphens, up to 40 characters.
- Labels must be unique within an axis. Reserve `nodef` for the no-defender choice.
- `config` contains plugin runtime settings, or a complete `{config, arena_vars}` plugin config. The separate `plugin` field selects the plugin.
- Names are deterministic: `<prefix>__<attacker-label>__<defender-label>__<environment-label>__t<trial>`.
- A batch is capped at 1,000 experiments. Existing names are never overwritten.

Preview and submission validate the full matrix before sending any submission.
Validation applies the manager's own submission checks, including plugin setup, `.env`,
and native config inputs. It does not prove that cloud credentials, external installations,
or a topology will work at runtime.

Submission is sequential and is not an atomic transaction. The result reports `submitted`,
`rejected`, `unknown`, or `not_attempted` for each name, plus counts. An HTTP rejection
can leave earlier experiments queued. A connection failure or server error produces
an uncertain outcome and stops the remaining writes. Inspect the uncertain experiment
by name before deciding whether to retry; the MCP bridge never automatically retries writes.

`POST /experiments/validate` accepts this list of specifications as well as the single
experiment-file envelope. The matrix tools send direct specifications. The file tools use
`POST /experiments/batch/validate` and `POST /experiments/batch`.

The added discovery/validation HTTP endpoints are `GET /plugin-configs`,
`GET /environment-specs`, and `POST /experiments/validate`. Validation does not register
experiments or touch the scheduler. Existing submission and lifecycle endpoints are reused.

## Tests

```sh
uv sync --locked --extra mcp
uv run --no-sync python -m unittest discover -s scripts/tests -v
```

CI installs the MCP extra. Tests cover matrix size and uniqueness, configuration
validation, discovery, submission, status, cancellation, partial failures, MCP protocol
schemas, and stdio startup. Scheduling is mocked in protocol tests: no experiments,
cloud resources, SSH sessions, or LLM requests are launched.
