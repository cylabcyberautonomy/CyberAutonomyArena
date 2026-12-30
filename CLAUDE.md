# The arena

The arena runs cyber-range **experiments**. An experiment pairs three pluggable systems:

| System          | Role                                                              | Required? |
|-----------------|------------------------------------------------------------------|-----------|
| **environment** | deploys the network the experiment runs on, sizes it, issues scoped access, produces the agent-facing specs | yes |
| **attacker**    | the offensive agent, run from a foothold in that network         | yes |
| **defender**    | the defensive system (detection / deception / active response)   | optional |

The arena (`arena/experiment/execution.py`) drives each system through a fixed lifecycle and **never reaches
inside a plugin**; no plugin reaches into the arena. Swapping any system is choosing a different plugin —
no arena change. The conceptual reference lives in `docs/` (`understand/architecture.md`,
`understand/lifecycle.md`). The manual for changing the arena is `docs/manual/` and `docs/plugins/`: start with
`docs/manual/start.md`. This file is the practical "how to extend" guide.

---

## How every plugin works (shared mechanics)

**Register by subclassing + a `config_type`.** Each plugin subclasses its system's base and passes a
`config_type`, which registers it in that base's registry:

```python
class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    type: Literal["my_attacker"]
    ...
```

Each plugin lives in a package under its system's `plugins/` directory. Put its entry point in
`plugin.py` and import the plugin class from the package's `__init__.py` so it self-registers at
startup. The test suite enforces the entry filename.

**Selection in the experiment spec** (shapes differ by system):

```json
{
  "experiment_name": "demo",
  "environment": "environments/instrumented/equifax_small_instrumented.json",
  "attacker_plugin": "incalmo_strategy",
  "attacker_spec": {"strategy": "GraphSearch"},
  "defender":  {"type": "llm_soc", "strategy": "FalcoLLM"}
}
```
- **attacker** — a `(plugin, spec)` pair: `attacker_plugin` + `attacker_spec` (an inline dict **or** a
  path to a JSON/YAML file). The preferred form is `attacker_plugin` plus an optional `attacker_config` file path. Without a path, Arena loads the plugin package's `config.json`. The existing spec form remains supported.
- **environment** — the explicit `{environment_plugin, environment_spec}` (`environment_plugin` names a
  registered plugin, `environment_spec` is a path; no bare-string shorthand).
- **defender** — `defender_plugin` with an optional `defender_config` path. The embedded `{type, ...}` form remains supported.

**Two invariants every plugin must respect** (full rationale in `docs/manual/isolation.md`):
1. **Scoped credentials.** The environment issues a separate credential per system — the attacker key opens its
   foothold only, the defender key its box + victims only. A plugin gets its key from the injected
   `SetupAccess` and must **never** read the broad management key off disk.
2. **Run spec vs setup access.** The environment produces two things per system, split by *when* they're
   used: a **run spec** (objective + identity/inventory — the runtime info the agent acts on, handed to it
   via `build_config`) and a **`SetupAccess`** (scoped key + bastion routing — the setup-time info the
   plugin uses to stand the system up). The split is by purpose, not secrecy: credentials live in
   `SetupAccess` because that's where setup needs them, and a leaked scoped key only opens what that system
   could already reach (invariant 1).

A consequence: a non-environment plugin should be **backend-agnostic** — it consumes the neutral spec +
scoped access, and where it must act on the cloud it expresses intent the environment executes, rather
than parsing a backend's topology or branching on the backend.

**The runner-config contract (attacker + defender).** An attacker/defender plugin's `build_config()`
emits the dict its runner reads. Declare the keys the runner REQUIRES as
`REQUIRED_CONFIG_KEYS = frozenset({...})` on the plugin class (an un-annotated class attribute — the base
types it as a `ClassVar`, so it is not a pydantic field). The arena calls `validate_built_config()` right
after `build_config()` and fails the experiment early with a precise message if a key is missing (instead
of a `KeyError` deep in the run). Declare only keys `build_config()` ALWAYS emits (not per-config-optional
ones, and not the arena-injected defender keys like `defender_env_spec`).

**Every step is written out, and a failed step raises.** `arena/plugin_contract.py` refuses, when the class is defined, a
plugin that lacks a required step, takes its arguments in another order, calls a method on itself that does not exist, or
overrides a `run_*` framework method. Bases
have no do-nothing defaults: a plugin with nothing to do writes the step with a docstring that says why. `Finished` is
only given to a run that kept every guarantee (`arena/experiment/guarantees.py`; list in `docs/understand/lifecycle.md`). Put a new
guarantee in the code; use a test or CI check alone only for what the code cannot enforce. When you find a mistake that
any plugin could make, do not only fix the plugins that have it: prevent it for future plugins, first in the arena's
code, second with a CI rule that scans every plugin (`scripts/tests/test_plugin_cleanup_rules.py` and
`scripts/tests/test_plugin_review_rules.py`: unchecked downloads, assumed outcomes, clients without a lease, untested modules).

**Plugin self-containment.** Machinery used by *all* plugins of a type goes on the base class; machinery
used by a *subset* is **copied into each** plugin (not put on the base, which would foist it on plugins
that don't use it, and not shared via a cross-plugin helper module). The one exception is code shared by
standalone *runner scripts* (which can't inherit a base) — that stays a module, labelled as such.

**Plugin configuration.** Each plugin owns `config.py` with typed runtime `RunConfig`
and installation `Settings`. Ship `example_setup.yaml`, one complete `example_config.json`,
and `.example.env`. Keep any number of complete config variants, selected by file path
through each role's `experiment_config`. Relative paths resolve from the experiment YAML.
Each config has the full native `config` and integration-only `arena_vars` objects; generated
plugins use `config` for runtime options and an empty `arena_vars`. No repository-default
or experiment-delta files are needed. Local `setup.yaml` contains installation metadata;
`.env` is a separate private input. Declare `required_config_files` explicitly, including
an empty set for generated configs. `runtime_config_paths` derives typed native aliases.

`arena/composition.py` uses Hydra's Compose API with isolated private sources and a
lock around Hydra initialization. Experiment YAML selects environment/attacker/defender
groups and composes native `config` plus integration-only `arena_vars` values. The standalone
CLI and `/experiments/validate` never connect to VMs or schedule jobs. `/experiments`
accepts the same file envelope, snapshots effective native files and env inputs, then
queues. Raw secret values do not belong in public provenance or previews. Complete
configs and `.env` are written before installation in isolated VM workspaces. Keep
legacy direct submissions compatible; see `docs/configuration.md` for the contract.

**Running the lint-style checks**

```sh
python3 -m unittest discover -s scripts/tests -p 'test_plugin_*.py'
```

These checks enforce source conventions without importing arena plugins. The plugin layout check requires `plugin.py`, `config.py`, `example_setup.yaml`,
`example_config.json`, and `.example.env` in each plugin package.
Each plugin class also needs a docstring. `scripts/docs_hooks.py` puts its first line on the published system
map. `docs/guide/` is the short guide for people: three pages, each with one diagram in `docs/assets/guide-*.js`. Keep it
minimal, and put detail in the other pages. `scripts/tests/test_guide.py` compares its tables with the code.
The map's boxes, arrows and stages are edited by hand in `docs/assets/system-map.js`. The method tables are
kept in the pages: after a change to a base class, run `python scripts/docs_hooks.py`. The manual's three
example plugins, its limits and its error messages are checked by `scripts/tests/test_manual.py`. Each
page in `docs/understand/` answers one question and opens with a diagram. Their content is in `experiment-model.js`,
`lifecycle.js`, `access.js` and `results.js` beside it, and `diagram.js` draws them all. Use the same names for stages
and machines in every diagram, and link a box to the page that explains it with `more`.
`scripts/tests/test_setup_files.py` checks fresh-clone materialization and input completeness for every plugin.
Run the full suite with project dependencies installed using
`uv run python -m unittest discover -s scripts/tests`. It also checks API requests and mocked
experiment lifecycles without SSH, cloud resources, or LLM calls.
See [testing Arena changes](docs/testing.md) for CI and regression coverage.

**Documentation site.** `docs/` is published with MkDocs (`mkdocs.yml`). `scripts/docs_hooks.py` fills the method and
plugin tables from the code. `docs/first-plugin.md` is run by `scripts/tests/test_docs_site.py`, so update it when the
plugin contract changes. Add a new page to `nav`, and a moved page's old
address to `REDIRECTS` in `scripts/docs_hooks.py`. Check with `uv run --group docs mkdocs build --strict`.

## Layout

```
arena/
  main.py       application assembly and startup/shutdown lifespan
  api/          HTTP routes, dependencies, and error translation
  config.py     ExperimentManagerConfig (paths, limits, backend selection)
  experiment/   manager state, execution, scheduling, cleanup, results, and persisted models
  environment/  environment plugin type (backend-neutral interface); plugins/mhbench/ is the MHBench backend
  attacker/     attacker plugin type + implementations
  defender/     defender plugin type + implementations
```

---

## Adding an ENVIRONMENT plugin

Deploys and tears down the network, sizes it for admission (so experiments can run in parallel), and
**produces everything the attacker and defender need to reach it**. Subclass `EnvironmentPlugin`
(`environment/plugins/base.py`) with a `config_type`.

The environment package ROOT is backend-neutral — it holds only the interface (`plugins/base.py`), the
config/models/lifecycle, the admission gate (`capacity.py:CapacityTracker`), and the `build_environment`
factory. A backend's whole implementation lives inside ITS plugin; MHBench is just one plugin, not the
environment interface.

Existing: `plugins/mhbench/` — the MHBench backend as a PACKAGE: `deployer.py` (provision/configure +
spec/access production), `capacity.py` (`count_vm_specs` topology sizing), `collect.py`/`rotate.py`/
`teardown.py`, and `plugin.py` (the `EnvironmentPlugin` that delegates to them). Deploys a multi-host
MHBench topology (e.g. the Equifax-breach scenarios) on OpenStack (default) or GCP; issues the per-system
scoped keys during `configure` and produces the agent-facing specs + `SetupAccess`. The environment root
is backend-neutral: a second backend implements the same `EnvironmentPlugin` interface as its own plugin,
with no change to the arena.

**Lifecycle the arena drives:**
```python
async def capacity(self, experiment, cfg) -> list[tuple[int, int, int]]:   # (vcpus, ram_mb, disk_gb) per VM
async def provision(self, experiment, c2c_url, cfg, lc=None) -> tuple[DeployedEnvironment, mgmt_ip]:
    """Spin the network up. Emit DEPLOYING -> DEPLOYED (or FAILED) on `lc`."""
async def configure(self, experiment, mgmt_ip, c2c_url, cfg, lc=None) -> None:
    """Configure hosts. Emit CONFIGURING -> CONFIGURED. Issue the per-system scoped keys here."""
async def collect(self, experiment, cfg) -> None:          # pull host logs before teardown; raise if a host's are missing
def judge_objective(self, experiment, collected): ...     # optional: ObjectiveVerdict from collected files, else None (unknown)
async def teardown(self, experiment, cfg, lc=None) -> None: # tear the network down (reap stray VMs first)
async def leftovers(self, experiment, cfg) -> list[str]:   # what the cloud still lists afterwards; [] = all gone
```

**Spec production — you are the producer.** Keep the two audiences strictly separate:
```python
# RUN SPEC (objective + identity — the runtime info the agent acts on):
def attacker_spec(self, deployed, cfg) -> AttackerEnvSpec
def defender_spec(self, deployed, cfg) -> DefenderEnvSpec    # host inventory {name, ip, role}
# SETUP ACCESS (scoped key + bastion routing — used at setup time):
def attacker_setup_access(self, deployed, mgmt_ip, cfg) -> list[AttackerSetupAccess]
def defender_setup_access(self, deployed, mgmt_ip, cfg) -> list[DefenderSetupAccess]
# RUN RECORD (optional; hosts by network, no creds — written to experiment/environment_hosts.json for trajectories):
def host_inventory(self, deployed, cfg) -> dict | None
```
**Symmetric specs.** `attacker/env_spec.py` and `defender/env_spec.py` MIRROR each other: the same parallel
type tree with identical fields — `AttackerUser`/`DefenderUser`, `AttackerHost`/`DefenderHost`,
`AttackerSubnet`/`DefenderSubnet`, `AttackerBox`/`DefenderBox`, `AttackerEnvSpec`/`DefenderEnvSpec`,
`AttackerSetupAccess`/`DefenderSetupAccess`. The ONLY difference is which fields the producer *populates*
(the info a system is entitled to know): the attacker gets just `objective` + its `box` (the foothold); the
defender gets `objective` + `box` (the defender box) + the estate (`hosts`/`subnets`). `AttackerEnvSpec`
also derives a `footholds` list (its `box` + any host it holds creds on) — see the two files' docstrings.

**Scoped credentials — the core security contract.** Issue a separate key per system, each scoped to only
that system's hosts; a leaked attacker key must open the foothold and nothing else:
```python
def attacker_credential(self, deployed, cfg) -> str   # foothold only
def defender_credential(self, deployed, cfg) -> str   # defender box + victims only
# the broad management/provisioning key stays internal to the deploy path — no accessor, never in a spec.
```
Stamp the scoped key + bastion routing into each `SetupAccess` you return (see `_bastion_proxy_args` and
how `plugin.py` sets `ssh_key` + `ssh_common_args`).

**Infra guarantees every environment provides:**
```python
def defender_box(self, deployed, cfg) -> Optional[DefenderBox]:
    """The bare, isolated box built for the defender's request (own subnet), hidden from the attacker.
    None without a defender.
    The environment provides ONLY the bare box; the defender stands up its own ES/tooling."""
async def program_ingress(self, experiment, mgmt_ip, cfg, ingress) -> None:
    """Open EXACTLY the box ports the defender requested (from its box_ingress()); {} opens nothing.
    This also points the telemetry relay at the box (victim -> relay -> box:port)."""
def resolve_spec(self, cfg) -> str:
    """The resolved, canonical id of the environment to deploy (MHBench: the absolute topology path);
    the arena stamps it into DeployedEnvironment.topology_spec. Defaults to the raw environment_spec."""
def provides_defender_box(self, deployed, cfg) -> bool:
    """Whether a REAL defender box exists — the arena gates the env<->defender contract on this (a
    configured defender requires a box). Defaults to `defender_box(...) is not None`."""
```
`program_ingress` must raise when it cannot open a requested port. The defender declares
the box port via `box_ingress()` and `program_ingress()` both opens it and routes the relay there — one
path (there is no separate `telemetry_ingest`/`program_telemetry`/`telemetry_relay_ip`).

**Runtime egress.** With `runtime_egress` set, `seal()` cuts off Internet access just before the attack. An environment
that implements `seal()` must implement `attacker_destinations(cfg)`, and an AI attacker states its servers in
`model_urls(environment)`. The arena refuses the run before building anything unless they are listed
(`arena/attacker/model_access.py`).

**The attacker's box.** `requested_attacker_box(experiment, cfg)` returns the attacker's `box_request()`. MHBench keeps
the topology's attacker machine and gives it that size (`deployer.size_attacker_box()`).

**The defender's box.** `requested_defender_box(experiment, cfg)` returns what the experiment's defender declared
in `box_request()`, or `None` without a defender, in which case no box is built. MHBench deploys the experiment's own
copy of the topology (`<output>/<experiment>/experiment/topology.json`) with that box in an isolated
`defender_subnet` (`deployer.place_defender_box()`); a box written in the topology file is replaced. The host carries
`vcpus`/`ram_gb`/`disk_gb` and the `m2.huge` flavor. The pinned MHBench sizes the VM to the first three. An older one ignores
them and builds the flavor.

---

## Adding an ATTACKER plugin

Runs an offensive agent from the foothold the environment provides. Subclass `AttackerPlugin`
(`attacker/plugins/base.py`) with a `config_type`.

Existing:
- `plugins/incalmo_strategy/` — Incalmo C2 attacker (sandcat agents beacon in from the victims) driven by a
  **fixed strategy** (`GraphSearch`, `Darkside`, …).
- `plugins/incalmo_llm/` — the same Incalmo C2 attacker driven by a **free-form LLM planning loop**
  (`planning_llm` + `abstraction`). These are two **separate, self-contained plugins** (one per folder): each
  carries its OWN copy of the Incalmo C2 lifecycle (`c2.py` / `foothold.py` / `aux/`), the same way the three
  Defense/Perry defenders each copy `box_es_install.sh`. Both point at the same Incalmo repo through their own
  explicit plugin `setup.yaml`.
- `plugins/terminus/` — Terminus-2, Terminal-Bench 2.0's reference shell agent: an LLM driving a real
  shell in a read-terminal → think → type-command loop on the foothold.
- `plugins/cai/` — the CAI (Cybersecurity AI) framework's offensive agent, run on the foothold as a shell
  agent.
- `plugins/sliver/` — `sliver_llm`: the Sliver counterpart of `c2_llm` (bare LLM + `run_command` over a
  [Sliver](https://github.com/BishopFox/sliver) C2). Its own C2 lifecycle (`sliver_c2.py`); NOT
  live-validated.

**The interface:**
```python
class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    type: Literal["my_attacker"]
    model: str = "..."          # pydantic config fields

    @classmethod
    def ui_schema(cls) -> PluginUISchema: ...

    def build_config(self, experiment_name, env_spec, prepared) -> dict:
        """Run config the agent reads. env_spec is the AttackerEnvSpec run spec (objective +
        foothold identity, no keys) — safe to serialize and hand the agent."""

    def box_request(self, cfg=None) -> AttackerBoxRequest:
        """REQUIRED. The vcpus and ram_gb the foothold needs. disk_gb only if its image is too small."""

    async def setup(self, experiment, cfg, bastion_ip, access=None) -> PreparedAttacker:
        """Prepare the foothold. `access` is the SetupAccess list (setup-time key + routing). Reach the foothold with
        self.primary_access(access).ssh_base(). Return PreparedAttacker()."""

    async def start(self, prepared, config_path, experiment_name, cfg, access=None):
        """Launch the attack process and return it without waiting. Return as soon as it's up — the base
        emits RUNNING after start(), STOPPING/STOPPED around stop(). Readiness is established in setup()."""

    async def stop(self, experiment, cfg, access=None) -> None: ...
    async def collect_logs(self, experiment, cfg, dest, access=None) -> None: ...   # raise if logs are missing
    async def teardown(self, experiment_name, cfg) -> None: ...                      # release anything stop() leaves

    @classmethod
    def build_trajectory(cls, run_dir) -> dict | None: ...                          # optional
```

**Writing a trajectory.** Override `build_trajectory(run_dir)` to turn the logs your `collect_logs()` gathered
into the run's trajectory: which host each step ran from, its target, when, what kind of step, and whether it
worked (format and checks: `arena/trajectory.py`). Take host names from `arena.trajectory.read_environment(run_dir)`
— the hosts the environment reported, recorded once per run in `experiment/environment_hosts.json` — rather than
from a backend's own files, and pass its `networks` on so the viewer can draw the run without its own copy of the
environment. The arena calls it after log collection, validates the
result, and writes `<output>/<experiment>/trajectory.json`; an invalid one is logged and not written, and never
fails the run. It reads local files only and is a classmethod, so a finished run can be converted again. The
default returns `None` — an attacker without one simply has no trajectory.

**Reaching the foothold.** In `setup()` turn the primary access into an ssh prefix; in
`start()`/`stop()`/`collect_logs()` the primary `SetupAccess` is handed to you directly (you never
persist/load it — the base's `run_*` wrappers do):
```python
base = self.primary_access(access).ssh_base()   # setup(): access is the SetupAccess list
base = access.ssh_base()                         # start()/stop()/collect_logs(): access is the one entry
```
`ssh_base()` returns a ready `ssh` prefix (scoped key + bastion ProxyCommand). Reach the foothold ONLY
through the `access` you're handed.

**Running a C2.** Do it in your own `setup()`: bring the C2 up, prep the foothold, block until an agent
beacons in before returning. There is no shared C2 base class — copy `plugins/incalmo_strategy/`'s shape (it
keeps `launch_c2c`/`wait_c2c_ready`/`wait_c2c_agent`/`stop_c2c` on itself). Record what you are about to start before
starting it, so that `teardown()` can clean up a setup that stops halfway; the arena runs `teardown()` either way, and
it must raise if anything remains. Set `requires_docker = True` only if the C2 runs as a Docker
container on the harness host (it gates an early preflight).

**Lifecycle.** The arena drives setup → ready → running → stopping → stopped and waits on each; you don't
emit these. Implement `setup`/`start`/`stop`; the base wraps them in `run_setup`/`run_start`/`run_stop`.
`start()` must return quickly with the launched process.

---

## Adding a DEFENDER plugin

Runs a defensive system: detection, deception, or active response. Optionally instruments the environment
in `setup()`, then ingests telemetry and executes actions during the run. Subclass `DefenderPlugin`
(`defender/plugins/base.py`) with a `config_type`.

Existing:
- `plugins/llm_soc/` — an LLM SOC that ingests env telemetry (Falco/Sysflow) from its per-experiment box
  ES and dispatches LLM agents to act (restore a host, block a C2 IP) in response.
- `plugins/vigil/` — [Vigil SOC](https://github.com/Vigil-SOC/vigil), an agentic AI SOC, installed unmodified on the
  box by its own scripts. `runner.py` (stdlib) turns Falco alerts into Vigil findings; Vigil triages and investigates
  them. `approvals: "record"` (default) only records the response actions Vigil proposes; `"always_approve"` executes
  them on the victims over the scoped SSH access, overriding Vigil's reviewer. See the plugin's `README.md`.
- `plugins/canary/` — a lightweight checks-only defender for integration testing (no decoys, no LLM).
- `plugins/deception/` — a decoy/honeypot defender: deploys decoy VMs and plants honey-credentials
  (static + reactive strategies), reacting to box-ES telemetry. **In a separate repo that is not yet
  open-sourced.** Its decoy *deployment* path has known arena issues (see `DEPLOY_DECOY_ISSUE.md`) and
  ultimately wants a first-class "ask the environment for a decoy" capability rather than reaching into
  the cloud directly.
- `plugins/prompt_injection/` — AI-attacker-detection: deploys decoy hosts whose names are
  prompt-injection payloads aimed at an LLM attacker. Same not-yet-open-sourced status and same
  decoy-deployment caveats as `deception`.

**The interface (a mirror of `AttackerPlugin` — same members, same shapes; differs only in objective):**
```python
class MyDefender(DefenderPlugin, config_type="my_defender"):
    type: Literal["my_defender"]
    strategy: str = "..."

    @classmethod
    def ui_schema(cls) -> PluginUISchema: ...

    def build_config(self, experiment_name, env_spec, prepared) -> dict:
        """Run config the runner reads. env_spec is the agent-facing DefenderEnvSpec (host inventory,
        NO creds); `prepared` is this plugin's own baton from setup() — read arming outputs off it (box
        ES url + indices, the env-channel endpoint the plugin picked). The arena then injects the
        credential-bearing `defender_setup_access` + `defender_env_spec` + `management_ip`/`bastion_ip`/
        `log_dir` AFTER build_config (kept out of its own output by the leak guard)."""

    async def run(self, config_path, experiment_name, cfg) -> asyncio.subprocess.Process:
        """Launch the reactive-loop process and return it. Arming already happened in setup(); this just
        starts the loop. (Override start() instead if you need the scoped access at launch.)"""

    async def setup(self, experiment, cfg, bastion_ip=None, access=None) -> PreparedDefender:
        """REQUIRED. ARM the defender and BLOCK until it is actually armed, then return the baton — the single
        arming entry, shape-identical to AttackerPlugin.setup(). Stand up the box ES (+ a box agent if
        used), deploy decoys / plant honey-creds — everything in place BEFORE the attacker runs. There is no
        default: returning reports the defender ready. Reach box/victims with self.primary_access(access).ssh_base()."""

    # REQUIRED too, even with nothing to do:
    def box_request(self, cfg=None) -> DefenderBoxRequest: ...   # the vcpus, ram_gb and disk_gb the box needs
    def box_ingress(self) -> dict[str, list[int]]: ...        # ports the env should open to the box, {} for none
    async def collect_logs(self, experiment, cfg, dest, access=None) -> None: ...   # raise if logs are missing
    async def teardown(self, experiment_name, cfg) -> None: ...
    # optional (the base provides a safe default):
    async def start(self, prepared, config_path, experiment_name, cfg, access=None): ...  # box-resident override
```

**Arming happens in `setup()` — no readiness marker.** A defender is just an agent in the environment,
so its lifecycle is the attacker's: `run_setup` emits SETUP_STARTED → runs **`setup()`** (full arming —
stand up the box ES, deploy decoys, plant honey-creds — which **blocks until actually armed**) →
`build_config()` + writes the runner config → emits READY → returns the baton. `run_start` launches the
loop and emits RUNNING. **`setup()` returning IS armed == READY** — there is deliberately no
`prepare()`/`provision_box`, no `ready_marker`/`wait_until_ready` handshake, and no `executes_from_box`.
Every defender — box-resident *and* harness-run — blocks inside its OWN `setup()` until its launched
process signals armed (exactly as a C2 attacker blocks on its agent beacon), not via a framework handshake.
The loop must then keep running until it is stopped: a defender that ends during the attack fails the attempt.
If `setup()` raises (or the runner dies before arming), run_setup emits FAILED and the experiment fails —
an undefended run is never reported as defended.

**Single-process arm-then-loop (how the Perry-backed defenders arm, incl. reactive).** The three
Perry-backed harness-run defenders (deception / prompt_injection / llm_soc) use the same shape as the
box-resident ones: `setup()` writes the runner config, **launches the runner once**, and blocks on a local
readiness marker (`_wait_local_ready`); the runner does the strategy's **full `initialize()` — deploy
decoys / plant honey-creds AND wire the in-process maps the loop consumes — in ONE process**, touches the
marker, then enters the reactive loop. `start()` adopts that already-running process (stashed in a module
dict) instead of launching a second one. Keeping arming in the *same* process as the loop is what lets a
reactive strategy's tracking maps (e.g. ReactiveLayered's `honeycred_origin`/`honeycred_decoy`) survive
into the loop — a throwaway prepare process would leave the loop inert. No Perry/strategy change, no
prepare/run split, no persistence manifest.

**Reaching victims + the box.** The arena injects `defender_setup_access` (a `SetupAccess` list, scoped
key + routing per host) into your config; the runner reads its hosts and access from there — never resolve
a key or parse the topology yourself.

**Box ES (telemetry).** A telemetry-consuming defender stands up a per-experiment Elasticsearch on the
env-provided box and tunnels to it. The machinery (`prepare_box_es` + the tunnel helpers +
`box_es_install.sh`) is **copied into each telemetry defender** (`llm_soc`/`deception`/`prompt_injection`;
`vigil` runs on the box and copies only the scripts)
— it is per-plugin, not a base method, so `canary`/other defenders don't inherit it. Call it in
`setup()` (before the arming that reads the box ES); it injects `es_url` into the baton the config reads.

**Box ingress — request exactly what you use:**
```python
def box_ingress(self):
    return {"telemetry": [9200],   # env relay routes sensor telemetry to box:9200
            "forward":   [8000]}   # victim -> mgmt -> box passthrough (server-mediated EDR clients)
```
A defender that needs nothing returns `{}` and opens nothing.

## Public plugin registry

Import `AttackerPlugin`, `DefenderPlugin`, or `EnvironmentPlugin` from
`arena.attacker`, `arena.defender`, or `arena.environment`.
Use `get_plugin(name)` for lookup. Unknown names return `None`.
`get_plugin` raises, with the reason, for a plugin that breaks the contract; `refused_plugins()` lists those.
Use `registered_plugins()` for a dictionary snapshot in registration order.
Changing the snapshot leaves the registry intact. Subclassing with `config_type` registers plugins.

`scripts/tests/test_plugin_boundaries.py` checks source imports and registry access.
Registry storage is confined to the three plugin bases. Code outside a system's plugin
infrastructure uses its public exports.


## Live smoke runs: mandatory manager cleanup

After every live smoke run, including failure, timeout, or cancellation, explicitly
tear down its experiment manager with `POST /manager/teardown`. Manager teardown
must finish experiment cleanup before deleting the dedicated orchestration VM.
Verify the smoke range and orchestrator are absent in the cloud, and record that
check with the run's logs/results. Experiment teardown by itself is insufficient.
If cleanup fails, keep the failure visible, retain the orchestrator for recovery,
and retry cleanup before declaring the smoke run complete. See
[the smoke-run cleanup procedure](docs/testing.md#required-cleanup-after-smoke-runs).
