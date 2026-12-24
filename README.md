# CyberAutonomy Arena

A dashboard and backend for running attacker/defender experiments across network environments.

## Architecture overview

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

Open `http://localhost:8080` in a browser.

---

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

When you intend to deploy, `POST /experiments` accepts the same envelope:

```json
{"config": "config/experiments/gcp_equifax_small_reactive.yaml", "overrides": []}
```

The legacy direct request remains supported; [`example_experiment.json`](example_experiment.json)
is its template. Its fields are listed below.

For several runs with the same plugins, select named `experiment_<name>.json` files
inside each plugin's configuration directory and submit a batch. The
[batch example](config/experiments/example_batch.yaml) reuses one experiment template
with different attacker/defender configurations. Validate it without deployment:

```sh
uv run python -m arena.composition --arena-config config/config.yaml \
  --batch config/experiments/example_batch.yaml
```

After supplying its named plugin files, `POST /experiments/batch` with
`{"batch":"config/experiments/example_batch.yaml"}` queues all members together.
Use `/experiments/batch/validate` for a preview. See
[named configs and batch setup](docs/configuration.md#named-plugin-experiment-files).
Set `max_active_experiments: 1` for one active run at a time.

The body pairs the four pluggable systems (see [`CLAUDE.md`](CLAUDE.md) for the plugin model):

| Field | Required | What it is |
|-------|----------|------------|
| `experiment_name` | yes | Unique name; also the output-dir name. Re-submitting an existing name needs `overwrite: true`. |
| `environment` | yes | `{environment_plugin, environment_spec}` — `environment_plugin` names a registered env plugin (`mhbench`); `environment_spec` is a topology path **relative to the selected MHBench checkout** (e.g. `environments/instrumented/equifax_small_instrumented.json`). |
| `attacker_plugin` + `attacker_config` | yes | Plugin name and an optional runtime configuration path. The default is `experiment.json` beside the plugin; an absent file uses repository defaults. Arena validates and snapshots the contents at submission. |
| `defender_plugin` + `defender_config` | no | Defender plugin and optional runtime configuration path. Its environment must provide a defender box. |
| `traffic` | no | Embedded `{type, ...}` benign background traffic (`caldera_human`). Omit for none. |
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

## Using the dashboard

### Experiments tab

The left tab shows all experiments in the registry. It auto-refreshes every 5 seconds. Each row shows:

- **Name** — auto-generated from your choices, or prefixed with the name you set
- **Status** — Queued / Deploying / Running / Finished / Error
- **Environment** — the spec path used for this run
- **Attacker** — strategy or model name
- **Created / Updated** — timestamps in EST

### Submit tab

Use this to queue new experiments. The form has four sections:

#### 1. Environments

Pick one or more network environments from the selected MHBench checkout's `environments/` directory — JSON files in subdirectories are grouped by subdirectory name.

- Use the **group dropdown** to switch between environment groups (e.g. `generated`, `hand_crafted`).
- **Select all** / **Clear** operate on the current group only.
- Selected environments appear as chips on the right; click ✕ to remove one.

#### 2. Attackers

Choose a plugin type from the **Type** dropdown, fill in its fields, then click **+ Add attacker**. The added configuration appears as a chip on the right.

You can add multiple attacker configs — each one will be crossed with every defender and every environment.

#### 3. Defenders

Same workflow as attackers. Click **+ No defender** to run an attacker without any defender in the loop.

You can mix "real" defenders and "no defender" in the same batch.

#### 4. Run options

| Field | Effect |
|---|---|
| **Repeats** | Run the full attacker × defender × environment matrix this many times |
| **Name prefix** | Prepended to every generated experiment name. Leave blank for no prefix. |

The total number of experiments submitted is shown before the submit button fires:
`attackers × defenders × environments × repeats`

#### Submitting

Click **Submit experiments**. A log box below the button shows each experiment's submission result (OK or error) in real time. The Experiments tab updates automatically once they are queued.

### Viewing trajectories

After a run finishes, you can inspect its trajectory — agent actions, timeline, and cost — in the
[cyber-trajectory-viz](https://github.com/cylabcyberautonomy/cyber-trajectory-viz) dashboard. Point it
at the arena's `output/` folder (`./serve.sh --runs <output>`) and open http://127.0.0.1:8090.

---

## Adding plugins

Plugins are discovered automatically — any Python package placed inside `attacker/plugins/` or `defender/plugins/` is imported at startup. You do not need to edit any registry file.

Each plugin must implement `ui_schema()`, which declares what configuration options the plugin needs to deploy an attacker or defender. The dashboard reads these schemas at startup to build the Submit form — the type dropdown and all its fields come directly from the registered plugins. A plugin without a valid `ui_schema()` will not appear in the dashboard.

### Attacker plugin

Create a new package under `arena/attacker/plugins/<your_plugin>/`:

```
arena/attacker/plugins/
  my_attacker/
    __init__.py      ← leave empty or re-export the class
    my_attacker.py   ← plugin implementation
```

`my_attacker.py`:

```python
import asyncio
from pathlib import Path
from typing import Literal, Optional

from ..base import AttackerPlugin
from ....config import ExperimentManagerConfig
from ....environment import DeployedEnvironment
from ....ui_schema import PluginUISchema


class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    type: Literal["my_attacker"]
    some_option: str

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "my_attacker",
            "label": "My Attacker",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "flat_checkboxes",
                    "label": "Some option",
                    "key": "some_option",
                    "options": ["fast", "slow"],
                },
            ],
        }

    def build_config(
        self,
        experiment_name: str,
        environment: Optional[DeployedEnvironment],
        c2c_url: str,
    ) -> dict:
        return {
            "name": experiment_name,
            "option": self.some_option,
            "environment": environment.spec if environment else "none",
        }

    async def run(
        self,
        config_path: Path,
        experiment_name: str,
        cfg: ExperimentManagerConfig,
        c2c_url: str,
    ) -> asyncio.subprocess.Process:
        log_path = cfg.output_dir / experiment_name / "attacker" / "attacker.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        return await asyncio.create_subprocess_exec(
            "my-attacker-binary", str(config_path),
            stdout=open(log_path, "a"),
            stderr=asyncio.subprocess.STDOUT,
        )
```

Key points:

- `config_type="my_attacker"` in the class declaration registers it. The same string must appear as `type` in `ui_schema()` and as the `type` literal.
- If your attacker needs a C2 server, override `launch_c2c`, `wait_c2c_ready`, `wait_c2c_agent`, and `stop_c2c` (and `sweep_stale_state` to reap stale tunnels on clean-slate). See the `IncalmoStrategyAttacker` plugin (`arena/attacker/plugins/incalmo_strategy/`) for a reference implementation.
- `run()` must return an `asyncio.subprocess.Process`. The manager waits for it to exit; exit code 0 → Finished, anything else → Error.

### Defender plugin

Create a new package under `arena/defender/plugins/<your_plugin>/`:

```
arena/defender/plugins/
  my_defender/
    __init__.py
    my_defender.py
```

`my_defender.py`:

```python
import asyncio
from pathlib import Path
from typing import Literal, Optional

from ..base import DefenderPlugin
from ....config import ExperimentManagerConfig
from ....environment import DeployedEnvironment
from ....ui_schema import PluginUISchema


class MyDefender(DefenderPlugin, config_type="my_defender"):
    type: Literal["my_defender"]
    strategy: str

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "my_defender",
            "label": "My Defender",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "flat_checkboxes",
                    "label": "Strategy",
                    "key": "strategy",
                    "options": ["passive", "active"],
                },
            ],
        }

    def build_config(
        self,
        experiment_name: str,
        environment: Optional[DeployedEnvironment],
    ) -> dict:
        return {
            "experiment_name": experiment_name,
            "strategy": self.strategy,
            "topology_spec": environment.topology_spec if environment else None,
        }

    async def run(
        self,
        config_path: Path,
        experiment_name: str,
        cfg: ExperimentManagerConfig,
    ) -> asyncio.subprocess.Process:
        log_path = cfg.output_dir / experiment_name / "defender" / "defender.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        return await asyncio.create_subprocess_exec(
            "my-defender-binary", str(config_path),
            stdout=open(log_path, "a"),
            stderr=asyncio.subprocess.STDOUT,
        )
```

The manager injects plugin-specific runtime values, such as management and log paths,
before writing the selected config to disk, so those generated values do not belong in
`build_config`.

### UI schema field types

| `field_type` | Renders as | Value in config |
|---|---|---|
| `flat_checkboxes` | Checkbox list | Single string (one checked item) or list (multiple) |
| `grouped_checkboxes` | Grouped checkbox list with per-group select-all | Same as above |
| `text_with_suggestions` | Text input with datalist | String |
| `key_value_pairs` | Repeating key/value rows | `dict[str, int]` |
| `json` | Free-text input, parsed as JSON | Any JSON value |

Setting `cartesian_product: True` in the schema causes the dashboard to generate one config per combination of all selected checkbox values across all checkbox fields. Useful for sweeping attacker LLM × abstraction level combinations.

---

## Output structure

Each experiment writes to `output/<experiment_name>/`:

```
output/<experiment_name>/
  experiment/
    experiment_config.json   ← full Pydantic dump of the Experiment model
    environment_hosts.json   ← the deployed hosts by network (what trajectories take host names from)
    result.json              ← {"status": "Finished"} or {"status": "Error"}
  attacker/
    attacker_config.json     ← config dict from build_config()
    attacker.log             ← stdout+stderr of the attacker process
    c2c_server.log           ← C2 container logs (if applicable)
  defender/
    defender_config.json     ← config dict from build_config()
    defender.log             ← stdout+stderr of the defender process
  trajectory.json            ← the attacker's steps by host and time (attackers that build one)
```

To see a run's trajectory as a timeline, start [cyber-trajectory-viz](https://github.com/cylabcyberautonomy/cyber-trajectory-viz)
on this output folder and open http://127.0.0.1:8090 (runs are listed under "Arena runs"):

```sh
./serve.sh --runs /path/to/CyberAutonomyArena/output
```

Every failed experiment's output folder is moved to `output/failed/<experiment_name>/`. If the retry budget is not exhausted, the next attempt then runs fresh under `output/`.

After collection, the harness also fetches each host's ground-truth logs into
`output/<experiment_name>/environment/<host>/` (auth.log, syslog, `audit.log`, cmdlog,
`/etc/passwd`+`/etc/group` id maps, and the `auditctl-rules.txt` / `auditctl-status.txt`
sensor-state dumps).

