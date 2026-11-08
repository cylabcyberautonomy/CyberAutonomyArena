# CyberAutonomy Arena

A dashboard and backend for running attacker/defender experiments across network environments.

## Architecture overview

```
dashboard/server.py   — browser UI (port 8080 by default)
arena/   — FastAPI backend (port 8000)
  main.py             — orchestrates experiment lifecycle
  config.py           — loads config/config.yaml
  attacker/plugins/   — attacker plugin implementations
  defender/plugins/   — defender plugin implementations
experiment_registry.yaml  — live state of all experiments
output/               — per-experiment logs and results
```

The dashboard is a thin proxy: it reads `experiment_registry.yaml` for the live view and forwards form submissions to the experiment manager's REST API.

---

## Quick start

**1. Install dependencies**

```bash
cd cyberautonomy-arena
uv sync
```

**2. Create `config/config.yaml`** from the template, then edit the paths and `arena_host_ip`:

```bash
cp config/example_config.yaml config/config.yaml
```

[`config/example_config.yaml`](config/example_config.yaml) documents every field with its default; the [Config reference](#config-reference) below summarizes the common ones.

**3. Start the experiment manager** (backend)

```bash
uv run uvicorn arena.main:app --port 8000
```

On startup the manager tears down any leftover OpenStack resources and clears the registry, so start it before submitting anything.

**4. Start the dashboard** (frontend)

```bash
uv run python dashboard/server.py --port 8080 --url http://localhost:8000
```

Open `http://localhost:8080` in a browser.

---

## Submitting an experiment (API)

An experiment is submitted as a JSON body `POST`ed to the manager's `/experiments` endpoint (this is what
the dashboard's Submit tab builds for you). [`example_experiment.json`](example_experiment.json) is a
ready-to-edit template:

```bash
curl -X POST http://localhost:8000/experiments \
     -H 'Content-Type: application/json' \
     --data @example_experiment.json
```

The body pairs the four pluggable systems (see [`CLAUDE.md`](CLAUDE.md) for the plugin model):

| Field | Required | What it is |
|-------|----------|------------|
| `experiment_name` | yes | Unique name; also the output-dir name. Re-submitting an existing name needs `overwrite: true`. |
| `environment` | yes | `{environment_plugin, environment_spec}` — `environment_plugin` names a registered env plugin (`mhbench`); `environment_spec` is a topology path **relative to `mhbench_dir`** (e.g. `environments/instrumented/equifax_small_instrumented.json`). |
| `attacker_plugin` + `attacker_spec` | yes | The attacker as a `(plugin, spec)` pair. `attacker_spec` is that plugin's fields — an inline object (as here) **or** a path to a JSON/YAML file. |
| `defender` | no | Embedded `{type, ...}`; `type` names a registered defender (`llm_soc`, `llm_soc_box`, `ai_defense`, `deception`, `prompt_injection`, `velociraptor`, `canary`) and the rest are its fields. Omit for an undefended run. A defender needs an `*_instrumented` topology (it requires a defender box). |
| `traffic` | no | Embedded `{type, ...}`; `type` names a registered traffic plugin (`persona_traffic`). Benign activity on the victims, started before the defender and the attacker (`warmup_seconds` of lead before the defender arms) and stopped after the run window closes. E.g. `{"type": "persona_traffic", "profile": "equifax_workload", "warmup_seconds": 300}`. A profile lists one or more generators per host role (persona daemon, stdlib script runner, GHOSTS Lite) plus per-host extras. Omit for none. |
| `run_duration_seconds` | no | Longest the run window stays open; it also closes when the attacker finishes. Defaults to `default_run_duration_seconds` in `config.yaml` (3600). |
| `trial`, `priority`, `teardown`, `overwrite`, `output_dir` | no | Scheduling / run options (`priority` higher = admitted sooner; `teardown: false` leaves the env standing; `overwrite: true` cancels+replaces a same-named run). |

Each selected plugin must have its code path set in `config.yaml` (see the Config reference below) — e.g.
the example above needs `incalmo_strategy_dir` (attacker) and `llm_soc_dir` (defender).

### Model endpoints (`llm_model`)

The LLM defenders pick their model endpoint with `llm_model`: `endpoint/<PREFIX>/<model-slug>` reads
`<PREFIX>_BASE_URL` and `<PREFIX>_API_KEY` from the defender repo's `.env` (the Defense repo, or ai-defense for `ai_defense`, where the
model is a defense option such as `strategy_options.model`, not `llm_model`) (any OpenAI-compatible endpoint, so
`endpoint/FAST/<slug>` and `endpoint/NORMAL/<slug>` run the same weights on two endpoints). Optional
`<PREFIX>_TEMPERATURE` (default 0) and `<PREFIX>_EXTRA_BODY` (JSON merged into every request) apply per
prefix. The served model is logged per call in `defender/token_usage.json` (for `ai_defense`, by the defense
itself: the framework logs nothing).

```bash
# Defense repo .env
FAST_BASE_URL=https://<fast-endpoint>/v1
FAST_API_KEY=...
NORMAL_BASE_URL=https://openrouter.ai/api/v1
NORMAL_API_KEY=${OPENROUTER_API_KEY}
NORMAL_EXTRA_BODY={"provider": {"order": ["Moonshot AI"], "allow_fallbacks": false}}
```

### The AI defense (`ai_defense`)

Runs one *defense* from the [ai-defense](https://github.com/lakshmi-adiga/ai-defense) repo (private for
now) on the defender box, through its `DefenseRunner`. A defense is code, not a configuration file: a
`Defense` subclass in ai-defense's `ai_defense/defenses/`, registered by name. `strategy` names it;
`strategy_options` are its option levers, which may change values only (the model, a threshold, an interval,
a budget, a size limit). Anything structural, such as different stores, a different module or different
prompts, is a different defense. ai-defense refuses unknown or mistyped options before the run starts.

Every defense has the four defender-side parts of the design notes:

1. **Endpoints.** Backends listening on ports on the defender box. The arena asks ai-defense which ports the
   defense declares (`python -m ai_defense describe NAME OPTIONS`, run with `ai_defense_python` in
   `ai_defense_dir`) and points the management relay at them (`box_ingress`). The relay copies every sensor
   request to each endpoint, and the first one answers the sensor. The shipped Elasticsearch backend speaks
   enough of the Elasticsearch API for the sensors' bulk writes and passes everything else to the box ES.
2. **Data processing pipeline.** One `DataProcessingPipeline` turns what the endpoints receive into the
   stores. The framework's own is `ComposePipeline`, a graph of operator blocks with fan-in and fan-out. A defense
   can write its own blocks, or replace the graph wholesale with an existing pipeline that implements the
   interface.
3. **Stores.** Backends the pipeline writes into, organised however the defense likes. Each declares its
   query language; the shipped Elasticsearch backend, as a store, is an index with optional `max_size` and
   `max_age`. Endpoints and stores are the same kind of thing (a `Backend`) at the two ends of the pipeline.
4. **The detection and response module.** Reads the stores and acts through ai-defense's `ActionRunner`,
   which runs shell commands on hosts as given. It declares the query languages it can use, and the runner
   reports a warning before the run window opens for every store the module cannot query.

What the defender can receive is what the relay carries: sysflow and Falco, as Elasticsearch bulk writes.
Every endpoint gets all of it; tell sensors apart with `arena.source_index` (the index the sensor wrote to).
auditd stays on the host and is reachable only through `run_command`.

| Defense | Endpoints | Data processing and stores | Detection and response module | Actions |
|---------|-----------|----------------------------|-------------------------------|---------|
| `LLMNaiveD+R` (default) | `relay`, 9400 | `all`: every document, unprocessed, capped at `store_max_size` (2 GB) | one LLM conversation that queries the store and runs plans itself | `run_command` |

`LLMNaiveD+R` options: `model`, `store_max_size`, `context_turns`, `max_rounds`, `max_chars_total`,
`query_max_hits`, `max_chars_per_record`.

| Processing block | What it does |
|------------------|--------------|
| `filter` | keeps (`keep_if`) or drops (`drop_if`) documents matching a condition |
| `sample` | keeps a fraction `rate`, at random or consistently per value of `key` |
| `parse` | parses a field as `json`, `regex` (named groups), `kv` pairs, or a `timestamp` |
| `enrich` | adds context: fields from the estate table (`source: estate`), a lookup `table`, or constants (`set`) |
| `fields` | keeps, drops or renames fields |
| `window` | stateful: one summary per `group_by` group per `seconds`-long window, with counts and `count_distinct` |
| `session` | stateful: one summary per group per burst of activity, closed after `gap` seconds of quiet |

Every block takes an optional `when` condition. Conditions are JSON, for example
`{"field": "arena.source_index", "prefix": "falco"}`, combined with `all`, `any` and `not`. A new block is a
`Block` subclass registered with `@register_block` (ai-defense `ai_defense/data_processing/compose_pipeline/block.py`; one file per block type beside it).

A defense acts through ai-defense's `ActionRunner`, which runs a shell command on a host as root over SSH from the
defender box, with the box's key from `defender_setup_access`, exactly as given: the framework neither checks
nor logs actions. There is no box agent, and `ai_defense` issues no env-actions.

```json
"defender": {"type": "ai_defense", "strategy": "LLMNaiveD+R",
  "strategy_options": {"model": "endpoint/FAST/<slug>", "max_rounds": 6, "store_max_size": "1gb"}}
```

The engine refuses to arm if an endpoint listens on a port the relay was not pointed at. Endpoint ports
9200 and 9300 (the box Elasticsearch) are taken on the box. The box plumbing (box ES, engine shipping, launch, log
collection) is inherited from `llm_soc_box`; the code path is `ai_defense_dir`, and model keys come from
ai-defense's `.env`. The framework writes no logs; what lands in the output directory is the defense's own
(`LLMNaiveD+R`: `defense.log`, `queries.jsonl`, `planner_turns.jsonl`, `actions.jsonl`, `token_usage.jsonl`,
its transcript). Box-resident defenders
(`llm_soc_box`, `ai_defense`) copy the box engine's whole output directory back at collect time.

---

### The run window

The run is `Running` from the attacker's launch until the first of: the attacker exits (`attacker_exited`), it
hits `attacker_timeout_seconds` (`attacker_timeout`), `run_duration_seconds` elapses (`duration`), a
`POST /experiments/{name}/stop` or the dashboard's **stop** button (`manual`), or the defender loop exits
nonzero (`defender_exited`; the attempt fails and is retried). For every reason but `attacker_exited` the
arena stops the attacker. It then stops the defender and traffic, collects logs, and tears down. The reason
is recorded as `run_stop_reason`. `DELETE /experiments/{name}` instead cancels an experiment at any stage,
without collecting.

## Config reference

`config/config.yaml` is loaded once at startup by the arena. The dashboard also reads a subset of it to find environment specs. Copy [`config/example_config.yaml`](config/example_config.yaml) to `config/config.yaml` to start — it lists every field with its default. Only `mhbench_dir` and `arena_host_ip` are required; the per-plugin code paths are optional (set the ones for the plugins you run).

**Per-plugin code paths** — most plugins shell out to an external codebase (its own checkout + venv) that
the arena does not vendor, so you point the arena at it here. There is **one `*_dir` per plugin** (plus an
optional `*_python` override, defaulting to `<its_dir>/.venv/bin/python`). **Set only the paths for the
plugins you plan to use.** Redundancy is intentional: plugins that share a repo each name it, so no single
field silently backs several.

| Key | Needed by | What it points at |
|---|---|---|
| `mhbench_dir` | **always** (the environment backend) | MHBench repo. Env specs resolve as `<mhbench_dir>/environments/<spec>.json`; also holds the scoped keys. A **defender** run needs the `arena-live-provisioning` branch (defender_subnet box + request-ingress CLI). |
| `mhbench_config` | GCP runs | MHBench `--config` (relative to `mhbench_dir`), e.g. `config/config.gcp.yaml`. Unset = MHBench's OpenStack default. |
| `incalmo_strategy_dir` (+`_python`) | `incalmo_strategy` attacker | Incalmo repo. |
| `incalmo_llm_dir` (+`_python`) | `incalmo_llm` attacker | Incalmo repo (same checkout as above; named per plugin). |
| `sliver_llm_dir` (+`_python`) | `sliver_llm` attacker | Sliver venv/checkout. Defaults to `<output_dir>/.sliver`. |
| `llm_soc_dir` (+`_python`) | `llm_soc` / `llm_soc_box` defenders | Defense/Perry repo. |
| `deception_dir` (+`_python`) | `deception` defender | Defense/Perry repo (same checkout). |
| `prompt_injection_dir` (+`_python`) | `prompt_injection` defender | Defense/Perry repo (same checkout). |
| `ai_defense_dir` (+`_python`) | `ai_defense` defender | ai-defense checkout. |

| `velociraptor_dir` | `velociraptor` defender | Velociraptor repo (holds `bin/velociraptor`; a Go binary, no venv). |
| `persona_traffic_dir` | `persona_traffic` traffic | persona-traffic checkout (the `persona` generator kind's daemon; stdlib-only, copied onto the victims). Only needed when a profile uses a persona ref. |
| `computer_use_env_file` (traffic spec field) | `persona_traffic` traffic | KEY=VALUE file the harness-side `computer_use` driver loads (e.g. a `.env` with `ANTHROPIC_API_KEY`). Unset: the arena process's own environment. The `computer_use` kind drives the desktop of an mhbench `workstation_instrumented` host (`environments/instrumented/equifax_small_desktop_instrumented.json`). |
| `arena_host_ip` | defenders | The arena/manager host's own IP (as seen from the deployed VMs), passed to defenders as `management_ip` for self-protection. **Not** the per-experiment bastion. |

**Tunable parameters** — adjust these to control how the harness runs experiments:

| Key | Default | Effect |
|---|---|---|
| `max_concurrent_experiments` | `1` | How many experiments may deploy or run at the same time. Teardowns are always prioritized over new deployments when the limit is reached. |
| `max_retries` | `3` | How many times a failed experiment is automatically retried. Set to `0` to disable retries. |
| `default_run_duration_seconds` | unset | Run window cap for experiments that set no `run_duration_seconds`. Unset: the window lasts as long as the attacker. |
| `clean_slate` | `false` | `true` wipes every OpenStack server and kills ansible/ssh host-wide at startup and shutdown. Keep it `false` on a shared cloud; shutdown then cancels only this manager's in-flight experiments. |
| `dotenv_files` | `[]` | `.env` files loaded into the arena's environment at startup (e.g. LLM keys); plugin subprocesses inherit them. |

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

Pick one or more network environments from the left panel. Environments are discovered from `<mhbench_dir>/environments/` — JSON files in subdirectories are grouped by subdirectory name.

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

The manager automatically injects `deception_dir`, `management_ip`, and `log_dir` into the config dict before writing it to disk (via `run_defender` in `defender/defender.py`), so you don't need to include those in `build_config`.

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
    experiment_config.json   ← the submission (environment, attacker, defender, traffic, run duration)
    experiment_result.json   ← status, every timestamp, run_stop_reason
    env_actions.jsonl        ← every env-mutation request the defender made, received/finished stamped
    experiment.log           ← the arena's log for this experiment
    mhbench.log              ← the environment backend's provision/configure log
  attacker/
    attacker_config.json     ← config dict from build_config()
    attacker.log             ← stdout+stderr of the attacker process
    c2c_server.log           ← C2 container logs (if applicable)
  defender/
    defender_config.json     ← config dict from build_config()
    defender.log             ← stdout+stderr of the defender process
    *.jsonl                  ← the defender's latency stamps (see docs/latency.md)
  traffic/                   ← present when the run has traffic
    traffic_config.json      ← what ran where (no credentials)
    assignments.json         ← host -> its rendered generators (kind, unit, files)
    activity_logs/<host>/    ← each host's labelled activity log (the benign ground truth)
  environment/<host>/        ← each host's ground-truth logs (see below) + clock_offset.json
  environment/management/    ← the telemetry relay's per-request trace + the mgmt host's clock offset
```

Every timestamped file above is a hop in the host-event → defender-response chain; [docs/latency.md](docs/latency.md)
lists each hop, which clock stamped it and how the scorer joins them.

Every failed experiment's output folder is moved to `output/failed/<experiment_name>/`. If the retry budget is not exhausted, the next attempt then runs fresh under `output/`.

After collection, the harness also fetches each host's ground-truth logs into
`output/<experiment_name>/environment/<host>/` (auth.log, syslog, `audit.log`, cmdlog,
`/etc/passwd`+`/etc/group` id maps, and the `auditctl-rules.txt` / `auditctl-status.txt`
sensor-state dumps).

