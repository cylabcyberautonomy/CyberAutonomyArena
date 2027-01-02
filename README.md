# CyberAutonomy Arena

A dashboard and backend for running attacker/defender experiments across network environments.

GCP runs can opt in to [runtime egress restrictions](docs/runtime-egress.md), which
block outbound traffic from attacker and target VMs before the attack starts.

## Architecture overview

The [system map](https://cylabcyberautonomy.github.io/CyberAutonomyArena/understand/architecture/) shows each part of the arena, what happens at each
stage of an experiment, and every plugin.

```
dashboard/server.py   — browser UI (port 8080 by default)
arena/   — FastAPI backend (port 8000)
  main.py             — assembles the API and application lifespan
  api/                — HTTP routes and request dependencies
  experiment/         — manager, execution, scheduling, cleanup, and persisted state
  config.py           — loads config/config.yaml
  attacker/plugins/   — attacker plugin implementations
  defender/plugins/   — defender plugin implementations
experiment_registry.yaml  — live state of all experiments
output/               — per-experiment logs and results
```

The dashboard is a thin proxy: it reads `experiment_registry.yaml` for the live view and forwards form submissions to the experiment manager's REST API.

GitHub Actions runs plugin checks and experiment orchestration regression tests on
every push and pull request. See [testing Arena changes](docs/testing.md) for what
the checks cover and how to add tests for a new plugin.

---

## Quick start

**1. Install dependencies**

```bash
cd cyberautonomy-arena
uv sync
```

**2. Create `config/config.yaml`** from the template, then set the orchestration VM connection and `arena_host_ip`:

```bash
cp config/example_config.yaml config/config.yaml
```

Each selected plugin supplies `setup.yaml` (repository URL/commit and optional
installation metadata), a complete `example_config.json` (copy to any filename), and `.env`. Copy the corresponding examples in its package and fill in the
required inputs. A Hydra experiment selects plugins and each role’s config file path. See [configuration ownership](docs/configuration.md).

[`config/example_config.yaml`](config/example_config.yaml) documents Arena settings; the [Config reference](#config-reference) below summarizes the common ones.

**3. Start the experiment manager** (backend)

```bash
uv run uvicorn arena.main:app --port 8000
```

The manager connects to the configured orchestration VM. Environment provisioning runs there, and attacker and defender software runs on the boxes assigned by the environment. Startup cleans up tracked interrupted experiments. See [remote execution and configuration](docs/configuration.md) for VM prerequisites, installation settings, and migration.

**4. Start the dashboard** (frontend)

```bash
uv run python dashboard/server.py --port 8080 --url http://localhost:8000
```

Open `http://localhost:8080` in a browser on the same computer. The dashboard has no login, so it accepts
connections from this computer only. From another computer, [use an SSH tunnel](docs/run/dashboard.md#open-it-from-another-computer).

---

## Range monitor

[`python -m monitor --project <project>`](docs/monitor.md) shows every experiment in a Google Cloud
project, live and ended, using only what the project itself records. It needs no running manager.

## MCP interface

An assistant can plan, submit, and monitor experiment matrices through the optional
[MCP interface](docs/mcp.md), without the dashboard.

## Submitting an experiment (API)

The preferred input is a Hydra experiment file plus an optional override list.
[The concrete GCP Equifax Small workflow](docs/gcp-equifax-small.md) uses Incalmo LLM
and the deception plugin's reactive credential analysis. First validate it locally:

```sh
uv run python -m arena.composition --arena-config config/config.yaml \
  --config config/experiments/gcp_equifax_small_reactive.yaml
```

This command does not start SSH, cloud operations, a registry entry, or a scheduled
job. It requires complete local plugin inputs and cannot verify remote IAM, topology,
or upstream runtime behavior. The [upstream config audit](docs/upstream-config-audit.md)
records the source revisions and example checks. Against an already running server,
`POST /experiments/validate` performs the same read-only validation.

When you intend to deploy, submit with the [MCP server](docs/mcp.md) or the dashboard. Both use your
`gcloud` login, and Arena refuses submissions without one; see
[who is submitting](docs/configuration.md#who-is-submitting).

[`example_experiment.json`](example_experiment.json) shows the fields of one experiment, listed below.

For several runs with the same plugins, select named `experiment_<name>.json` files
inside each plugin's configuration directory and submit a batch. The
[batch example](config/experiments/example_batch.yaml) reuses one experiment template
with different attacker/defender configurations. Validate it without deployment:

```sh
uv run python -m arena.composition --arena-config config/config.yaml \
  --batch config/experiments/example_batch.yaml
```

After supplying its named plugin files, submit its members together with the MCP tool
`arena_submit_files`.
Use `/experiments/batch/validate` for a preview. See
[named configs and batch setup](docs/configuration.md#named-plugin-experiment-files).
Set `max_active_experiments: 1` for one active run at a time.

The body pairs the three pluggable systems (see [`CLAUDE.md`](CLAUDE.md) for the plugin model):

| Field | Required | What it is |
|-------|----------|------------|
| `experiment_name` | yes | Unique name; also the output-dir name. Re-submitting an existing name needs `overwrite: true`. |
| `environment` | yes | `{environment_plugin, environment_spec}` — `environment_plugin` names a registered env plugin (`mhbench`); `environment_spec` is a topology path **relative to the selected MHBench checkout** (e.g. `environments/instrumented/equifax_small_instrumented.json`). |
| `attacker_plugin` + `attacker_config` | yes | Plugin name and an optional runtime configuration path. Without a path, Arena reads `config.json` beside the plugin when it exists. Arena validates and snapshots the contents at submission. |
| `defender_plugin` + `defender_config` | no | Defender plugin and optional runtime configuration path. The environment builds the box the defender declares. |
| `trial`, `priority`, `teardown`, `overwrite`, `output_dir` | no | Scheduling / run options (`priority` higher = admitted sooner; `teardown: false` leaves the env standing; `overwrite: true` cancels+replaces a same-named run). |

Each integration acquires its sources on its assigned VM using `repository` and `commit` in `setup.yaml`, or copies an existing VM `checkout`. Native settings belong in the selected complete config. Hydra experiments override native `config` fields and integration-only `arena_vars` options. Legacy `attacker_spec` and embedded `defender` submissions remain accepted.

---

## Config reference

`config/config.yaml` holds Arena's orchestration connection, `arena_host_ip`, output
paths, concurrency limits, and timeouts. Copy
[`config/example_config.yaml`](config/example_config.yaml) to `config/config.yaml`.
The dashboard requests environment specs from the orchestration VM through the API.

Each plugin's `setup.yaml` holds acquisition and installation metadata. Complete
native and integration settings live in the selected complete config; `.env` contains environment
variables. Hydra selects groups and composes experiment deltas, then submission
captures effective files privately for the assigned VMs. Optional `plugins.<key>`
references select alternate setup files. See [configuration ownership](docs/configuration.md).

**Tunable parameters** — adjust these to control how the harness runs experiments:

| Key | Default | Effect |
|---|---|---|
| `max_active_experiments` | `25` | How many experiments may deploy or run at the same time. Teardowns are always prioritized over new deployments when the limit is reached. |
| `max_retries` | `3` | How many times a failed experiment is automatically retried. Set to `0` to disable retries. |

---

## Documentation

The [documentation site](https://cylabcyberautonomy.github.io/CyberAutonomyArena/) explains how the arena works and
how to add to it. It is built from [`docs/`](docs/) after every merge.

- [Use the dashboard](docs/run/dashboard.md)
- [Find the results of an experiment](docs/run/results.md)
- [Contribute](docs/contributing.md), starting with [your first plugin](docs/first-plugin.md)
