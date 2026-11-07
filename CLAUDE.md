# The arena

The arena runs cyber-range **experiments**. An experiment pairs four pluggable systems:

| System          | Role                                                              | Required? |
|-----------------|------------------------------------------------------------------|-----------|
| **environment** | deploys the network the experiment runs on, sizes it, issues scoped access, produces the agent-facing specs | yes |
| **attacker**    | the offensive agent, run from a foothold in that network         | yes |
| **defender**    | the defensive system (detection / deception / active response)   | optional |
| **traffic**     | benign background activity on the victims (realistic noise for detection) | optional |

The arena (`arena/main.py`) drives each system through a fixed lifecycle and **never reaches
inside a plugin**; no plugin reaches into the arena. Swapping any system is choosing a different plugin —
no arena change. The conceptual reference lives in `docs/` (`architecture.md`, `lifecycle.md`, `latency.md`,
`plugins.md`, `security-model.md`); this file is the practical "how to extend" guide.

---

## How every plugin works (shared mechanics)

**Register by subclassing + a `config_type`.** Each plugin subclasses its system's base and passes a
`config_type`, which registers it in that base's `_registry`:

```python
class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    type: Literal["my_attacker"]
    ...
```

The plugins package imports every module under it on startup, so a class self-registers. **To add a
plugin, drop a file in the right `plugins/` directory — there is no central list to edit.**

**Selection in the experiment spec** (shapes differ by system):

```json
{
  "experiment_name": "demo",
  "environment": "environments/instrumented/equifax_small_instrumented.json",
  "attacker_plugin": "incalmo_strategy",
  "attacker_spec": {"strategy": "GraphSearch"},
  "defender":  {"type": "llm_soc", "strategy": "FalcoLLM"},
  "traffic":   {"type": "persona_traffic", "profile": "equifax_office", "warmup_seconds": 300}
}
```
- **attacker** — a `(plugin, spec)` pair: `attacker_plugin` + `attacker_spec` (an inline dict **or** a
  path to a JSON/YAML file). This is the only attacker form.
- **environment** — the explicit `{environment_plugin, environment_spec}` (`environment_plugin` names a
  registered plugin, `environment_spec` is a path; no bare-string shorthand).
- **defender** / **traffic** — the embedded `{type, ...}` form.

**Two invariants every plugin must respect** (full rationale in `docs/security-model.md`):
1. **No god key.** The environment issues a scoped credential per system — the attacker key opens its
   foothold only, the defender key its box + victims only, the traffic key the victims only. A plugin gets its key from the injected
   `SetupAccess` and must **never** read the broad management key off disk. `scripts/tests/test_no_god_key.py`
   enforces this.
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
of a `KeyError` deep in the run), and `scripts/tests/test_plugin_conformance.py` enforces it generically + pins the
per-plugin set in one data table. Declare only keys `build_config()` ALWAYS emits (not per-config-optional
ones, and not the arena-injected defender keys like `defender_env_spec`).

**Plugin self-containment.** Machinery used by *all* plugins of a type goes on the base class; machinery
used by a *subset* is **copied into each** plugin (not put on the base, which would foist it on plugins
that don't use it, and not shared via a cross-plugin helper module). The one exception is code shared by
standalone *runner scripts* (which can't inherit a base) — that stays a module, labelled as such.

**Plugin code paths.** A plugin that shells out to an external codebase (Incalmo, MHBench, the
Defense/Perry defender repo, Velociraptor, Sliver) needs that checkout's path set in
`config.yaml`. There is **one `*_dir` field per plugin** (plus an optional `*_python` override, defaulting
to `<its_dir>/.venv/bin/python`); **set only the paths for the plugins you use** — `mhbench_dir` is the one
always required (the environment backend). A plugin resolves its own path via `cfg.plugin_dir(self.code_dir_field)`
/ `cfg.plugin_python(...)`, where `code_dir_field`/`code_python_field` are ClassVars the plugin declares
(e.g. `llm_soc_dir`, `incalmo_llm_dir`). Redundancy is intentional: plugins sharing a repo (the two incalmo
attackers; the three Defense/Perry defenders) each name it, so no field silently backs several. See the
README's *Config reference* for the full table. (These still live in the top-level arena config; longer term
they belong in each plugin's own config — the way the environment-backend settings now live in the
environment layer: `arena/environment/config.py` owns `EnvBackendConfig`, loaded from config.yaml's
`env_backend:` section, and `ExperimentManagerConfig` no longer carries them.)

**Running the tests** (fast, cloud-free — run before committing):
```
pytest scripts/tests/
```
- `scripts/tests/test_arena_contract.py` — the 4-system contract (registration, config round-trip,
  `build_config`/`ui_schema` shapes) for the specific named baseline plugins.
- `scripts/tests/test_plugin_conformance.py` — registry-driven smoke tests: iterates EVERY registered plugin of
  each type and holds it to the shared base-class contract (instantiable, `ui_schema` well-formed,
  lifecycle methods present + right async-ness, `build_config` serializable + no credential leak). A new
  plugin is checked automatically; a failure names the plugin and lists every problem at once.
- `scripts/tests/test_attacker_lifecycle.py` — the attacker setup → ready → running → stopping → stopped handshake.
- `scripts/tests/test_defender_lifecycle.py` — the defender setup → ready → running → stopping → stopped handshake
  (mirror of the attacker: arming in `setup()`, READY on return, no readiness marker).
- `scripts/tests/test_traffic_lifecycle.py` — the traffic handshake, teardown ordering, rebuild→rearm, and
  `persona_traffic`'s role-profile resolution.
- `scripts/tests/test_no_god_key.py` — the scoped-key regression guard.

There are no cloud integration tests in pytest. End-to-end testing is opt-in and costs real cloud + LLM
credits — see `scripts/tests/README_live_smoke.md` (`run_experiment_smoke.py`, `run_dashboard_smoke.py`, and a
cheap no-cloud adapter probe). Run that before shipping a plugin that touches a real foothold.

## Layout

```
arena/
  main.py       the arena: the experiment lifecycle + admission/queueing
  config.py     ExperimentManagerConfig (paths, limits, backend selection)
  experiment/   the Experiment model + its persisted state
  environment/  environment plugin type (backend-neutral interface); plugins/mhbench/ is the MHBench backend
  attacker/     attacker plugin type + implementations
  defender/     defender plugin type + implementations
  traffic/      traffic plugin type + implementations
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
`teardown.py`, and `mhbench.py` (the `EnvironmentPlugin` that delegates to them). Deploys a multi-host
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
async def collect(self, experiment, cfg) -> None:          # pull host logs before teardown
async def teardown(self, experiment, cfg, lc=None) -> None: # tear the network down (reap stray VMs first)
```

**Spec production — you are the producer.** Keep the two audiences strictly separate:
```python
# RUN SPEC (objective + identity — the runtime info the agent acts on):
def attacker_spec(self, deployed, cfg) -> AttackerEnvSpec
def defender_spec(self, deployed, cfg) -> DefenderEnvSpec    # host inventory {name, ip, role}
# SETUP ACCESS (scoped key + bastion routing — used at setup time):
def attacker_setup_access(self, deployed, mgmt_ip, cfg) -> list[AttackerSetupAccess]
def defender_setup_access(self, deployed, mgmt_ip, cfg) -> list[DefenderSetupAccess]
def traffic_spec(self, deployed, cfg) -> TrafficEnvSpec             # victims {name, ip, role, users}
def traffic_setup_access(self, deployed, mgmt_ip, cfg) -> list[TrafficSetupAccess]  # victims only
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
def traffic_credential(self, deployed, cfg) -> str    # victims only (minted only when the run has traffic)
# the broad management/provisioning key stays internal to the deploy path — no accessor, never in a spec.
```
Stamp the scoped key + bastion routing into each `SetupAccess` you return (see `_bastion_proxy_args` and
how `mhbench.py` sets `ssh_key` + `ssh_common_args`).

**Infra guarantees every environment provides:**
```python
def defender_box(self, deployed, cfg) -> DefenderBox:
    """A bare, isolated box the defender runs on (own subnet), hidden from the attacker.
    The environment provides ONLY the bare box; the defender stands up its own ES/tooling."""
async def program_ingress(self, experiment, mgmt_ip, cfg, ingress) -> None:
    """Open EXACTLY the box ports the defender requested (from its box_ingress()); {} opens nothing.
    This also points the telemetry relay at the box (victim -> relay -> box:port)."""
def resolve_spec(self, cfg) -> str:
    """The resolved, canonical id of the environment to deploy (MHBench: the absolute topology path);
    the arena stamps it into DeployedEnvironment.topology_spec. Defaults to the raw environment_spec."""
def provides_defender_box(self, deployed, cfg) -> bool:
    """Whether a REAL defender box exists — the arena gates the env<->defender contract on this (a
    configured defender requires a box). Defaults to `defender_box(...) is not None`; MHBench overrides
    it to report the real isolated box only (not the mgmt-host fallback)."""
```
`program_ingress` defaults to a no-op, so a backend without a relay is still valid. The defender declares
the box port via `box_ingress()` and `program_ingress()` both opens it and routes the relay there — one
path (there is no separate `telemetry_ingest`/`program_telemetry`/`telemetry_relay_ip`).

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
  Defense/Perry defenders each copy `box_es_install.sh`. Both point at the same Incalmo repo via their own
  code-path field (`incalmo_strategy_dir` / `incalmo_llm_dir`).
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

    def build_config(self, experiment_name, env_spec, c2c_url) -> dict:
        """Run config the agent reads. env_spec is the AttackerEnvSpec run spec (objective +
        foothold identity, no keys) — safe to serialize and hand the agent."""

    async def setup(self, experiment, cfg, mgmt_ip, access=None) -> PreparedAttacker:
        """Prepare the foothold. `access` is the SetupAccess list (setup-time key + routing). Reach the foothold with
        self.primary_access(access).ssh_base(). Return PreparedAttacker()."""

    async def start(self, prepared, config_path, experiment_name, cfg, c2c_url, agent_c2c_url=None, access=None):
        """Launch the attack process and return it without waiting. Return as soon as it's up — the base
        emits RUNNING after start(), STOPPING/STOPPED around stop(). Readiness is established in setup()."""

    async def stop(self, experiment, cfg, access=None) -> None: ...
    async def collect_logs(self, experiment, cfg, dest, access=None) -> None: ...   # optional
```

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
keeps `launch_c2c`/`wait_c2c_ready`/`wait_c2c_agent`/`stop_c2c` on itself, plus a `sweep_stale_state()` hook
to reap orphaned C2 tunnels on clean-slate). Set `requires_docker = True` only if the C2 runs as a Docker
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
  ES and dispatches LLM agents to act in response (`FalcoLLM` restores a confirmed host;
  `FalcoLLMC2Block` blocks a confirmed host's C2 IP). `llm_soc_box` runs the same engine
  on the defender box.
- `plugins/ai_defense/` — the ai-defense repo's `DefenseRunner` on the defender box (inherits `llm_soc_box`'s
  box plumbing, but installs no box agent: the engine runs host commands itself over SSH), running one *defense*
  written as code in ai-defense (`ai_defense/defenses/`). Every defense has endpoints (box ports the relay
  forwards to), a data processing pipeline (the framework's `ComposePipeline` of operator blocks, or any pipeline
  implementing the interface), stores, and one detection and response module. `strategy` names the defense
  (`LLMNaiveD+R`: one LLM conversation does detection and response); `strategy_options` are its value-only
  option levers. The plugin asks ai-defense for the defense's ports (`describe`) in `box_ingress(cfg)`.
  See README "The AI defense".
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

    # optional (the base provides a safe default):
    async def setup(self, experiment, cfg, bastion_ip=None, access=None) -> PreparedDefender:
        """ARM the defender and BLOCK until it is actually armed, then return the baton — the single
        arming entry, shape-identical to AttackerPlugin.setup(). Stand up the box ES (+ a box agent if
        used), deploy decoys / plant honey-creds — everything in place BEFORE the attacker runs. Default:
        empty baton. Reach box/victims with self.primary_access(access).ssh_base()."""
    async def start(self, prepared, config_path, experiment_name, cfg, access=None): ...  # box-resident override
    def box_ingress(self, cfg=None) -> dict[str, list[int]]: ...  # ports the env should open to the box
    async def teardown(self, experiment_name, cfg) -> None: ...
```

**Arming happens in `setup()` — no readiness marker.** A defender is just an agent in the environment,
so its lifecycle is the attacker's: `run_setup` emits SETUP_STARTED → runs **`setup()`** (full arming —
stand up the box ES, deploy decoys, plant honey-creds — which **blocks until actually armed**) →
`build_config()` + writes the runner config → emits READY → returns the baton. `run_start` launches the
loop and emits RUNNING. **`setup()` returning IS armed == READY** — there is deliberately no
`prepare()`/`provision_box`, no `ready_marker`/`wait_until_ready` handshake, and no `executes_from_box`.
Every defender — box-resident *and* harness-run — blocks inside its OWN `setup()` until its launched
process signals armed (exactly as a C2 attacker blocks on its agent beacon), not via a framework handshake.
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
`box_es_install.sh`) is **copied into each telemetry defender** (`llm_soc`/`deception`/`prompt_injection`)
— it is per-plugin, not a base method, so `canary`/other defenders don't inherit it. Call it in
`setup()` (before the arming that reads the box ES); it injects `es_url` into the baton the config reads.

**Box ingress — request exactly what you use:**
```python
def box_ingress(self, cfg=None):   # cfg: the arena config, for a defender that asks its own code
    return {"telemetry": [9200],   # env relay routes sensor telemetry to box:9200
            "forward":   [8000]}   # victim -> mgmt -> box passthrough (server-mediated EDR clients)
```
A defender that needs nothing returns `{}` and opens nothing.

---

## Adding a TRAFFIC plugin

Generates benign background activity on the victims, so a defender is graded against realistic noise
instead of an unrealistically silent estate. Subclass `TrafficPlugin` (`traffic/plugins/base.py`) with a
`config_type`. Its lifecycle is the defender's (same signals, same `run_setup`/`run_start`/`run_stop`
wrappers); the differences are noted below.

Existing:
- `plugins/persona_traffic/` — runs a **list of generators per host**, one systemd unit each, chosen per
  host **role** from a profile (`profiles/*.json`, or inline):
  `{"default": ref | [ref], "roles": {role: ref | [ref] | null}, "hosts": {host: ref | [ref]}}`. A ref is a
  bundled persona name, an inline persona object, or `{"generator": kind, ...}`; `null` opts a role out;
  `hosts` adds extras on top of a host's role list (e.g. a job only `webserver0` can run). Kinds live in
  `generators.py` and register by subclassing `GeneratorKind`: `persona` (the persona-traffic daemon,
  vendored MITRE `pyhuman`, needs `persona_traffic_dir`), `script` (the plugin's own stdlib runner,
  `aux/script_runner.py`: weighted command groups as a Poisson process, `entry: ssh` enters through an SSH
  login on the host so commands descend from sshd), `ghosts_lite` (CMU SEI GHOSTS Lite from a
  timeline; binary fetched at install), and `computer_use` (a Claude computer-use agent driving an
  mhbench `workstation_instrumented` host's XFCE desktop over SSH + xdotool; **harness-side**:
  persona-traffic's `persona_traffic.computer_use` driver is launched by `start()` as the plugin's one
  harness process, so the model key never reaches a victim. The `evidence_forge` generator also hands it
  the planned tasks of employees' personal agents that persona-traffic's `agents` block puts in
  `computer_use` mode; `emulated` agents run on the workstation itself. Needs `ANTHROPIC_API_KEY` in the arena's environment or a KEY=VALUE file named
  by `computer_use_env_file`; every action is logged and a recorded log can be replayed without a model via
  `replay_from`). Script and computer_use specs may target peers with `{{hosts:<role>}}` /
  `{{ips:<role>}}` / `{{count:<role>}}` and scale their rate with `scale_by_role`. Each generator writes its
  own labelled activity log (`/var/log/bgtraffic/<name>.jsonl`, or its journal), collected to
  `output/<exp>/traffic/activity_logs/` — the benign ground truth for scoring. `equifax_workload` is the
  mixed-generator profile for the equifax topologies; `equifax_office` is the older single-persona one.

  Two more kinds model a whole estate rather than one host:
  - `evidence_forge` — Cisco Talos **EvidenceForge** (needs `evidence_forge_dir`) generates a baseline-only
    log bundle for the estate (one per distinct spec, cached by scenario + EvidenceForge commit), and the
    persona-traffic daemon executes it **verbatim**: real logins on a PTY (`login -f`, or `ssh` from the
    planned source host), commands typed at EvidenceForge's own timing, interactive programs driven by
    keystrokes for their recorded lifetime, web requests and connections exactly as planned. Its users and
    the files their commands reference are created on each host; a user's out-of-session activity runs
    through an agent inside one real login of theirs, so it carries their loginuid and descends from their
    session. Nothing is dropped: what is not executed (the OS's own activity — EvidenceForge's
    *prediction* of it — and duplicate sensor views) is kept in `generators/evidence_forge-*/recorded.json`
    for comparison. Spec keys: `seed`, `hours`, `intensity`, `role_personas`.
  - `internet` — the **emulated internet** on traffic's box (an environment `internet_gateway`, e.g.
    dev-mhbench's `equifax_small_plus`). It answers as every public IP for the estate subnets routed through
    it (DNS, web, TLS from a per-run lab PKI the victims trust, NTP), behind a firewall that exposes only
    what something legitimately refers to, with routed-looking TTLs. EvidenceForge's internet-origin
    traffic (visitors, inbound connections, outside logins) runs from the box at its planned public source
    IPs, with real browsers' TLS/HTTP2 handshakes (curl-impersonate, shipped to the box only).
    When the topology also has Windows hosts (`os: windows`, e.g. `equifax_small_plus`'s `visitor_subnet`),
    visitors whose User-Agent claims Windows Chrome or Firefox are sent by those exact browsers on them
    instead (Chrome for Testing 120, Firefox 121.0.1; pinned downloads shipped to the box): one request per
    visit, made the way a page would make it, nothing else sent, the VM mapped to the visitor's public IP
    only for that visit. The env issues a separate `visitor_key` that opens only those VMs; the box
    provisions them during its preflight (up to ~25 min while they boot).
  The box never takes the victims' defaults: it runs the profile's `box` list, or by default `internet`
  plus EvidenceForge's internet-side plan when the profile uses `evidence_forge`.

**The interface:**
```python
class MyTraffic(TrafficPlugin, config_type="my_traffic"):
    type: Literal["my_traffic"]
    # warmup_seconds: int = 0 is on the base — the lead traffic gets before the defender arms

    @classmethod
    def ui_schema(cls) -> PluginUISchema: ...

    def build_config(self, experiment_name, env_spec, prepared) -> dict:
        """The record of what traffic ran where (written to traffic/traffic_config.json). No credentials."""

    async def setup(self, experiment, cfg, bastion_ip=None, access=None) -> PreparedTraffic:
        """Install + START the generators and BLOCK until they are verified active. `access` is the
        victims-only TrafficSetupAccess list; the role of each host is on experiment._traffic_env_spec."""

    # optional (the base provides a safe default):
    async def run(self, config_path, experiment_name, cfg): ...   # a harness-side process; default None
    async def stop(self, experiment, cfg, access=None) -> None: ...
    async def collect_logs(self, experiment, cfg, dest, access=None) -> None: ...
    async def rearm(self, experiment, cfg, access) -> None: ...   # one host, after a defender rebuild
    async def teardown(self, experiment_name, cfg) -> None: ...
```

**Where it sits in the run.** The order is environment → traffic → defender → attacker. Traffic is set up
right after the environment is configured, then runs `warmup_seconds` before the defender arms, so the
defender never sees the environment without it. Generators must be steady and duration-independent (no
bursts or phases): the run can start and stop them at any time, and every window should carry the same
expected load. `persona_traffic` uses a Poisson process at each persona's `events_per_hour`.
It runs through the whole attack and stops last (after the defender); `_teardown` stops it and collects
its logs before the environment's host-log collection. **`setup()` raising fails the experiment**: a run
that asked for traffic is never reported as a quiet run.

**Differences from the defender.**
- Traffic acts on every host it was given, so `stop()`/`collect_logs()` receive the WHOLE access list,
  not one primary entry.
- The generators usually live on the victims, so `run()` defaults to returning `None` (no harness-side
  process). Override it only if your plugin drives traffic from the harness.
- **Rebuilds.** When a defender restores a victim (`RebuildHost`), the arena calls
  `environment.restore_traffic_access()` (MHBench re-injects the traffic key) and then `rearm()` on that
  host in the background, so the restore is not delayed and the restored host does not go silent — a
  silent host would tell the defender the restore happened.

**Realism is the plugin's job.** Anything a defender can use to tell traffic from users breaks the
benchmark: an install step visible in the attack-window logs, all activity descending from one daemon
process, the traffic key's logins. Keep generators baked into the images where you can, and make the
activity look like the host's real users.

