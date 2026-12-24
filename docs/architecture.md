# Architecture

The arena runs cyber-range **experiments**: an offensive agent attacks a victim network, optionally
against a defensive system. It is built so that each of those
roles is a **swappable plugin** behind a fixed contract — you change the matchup by choosing different
plugins, never by changing the arena.

## The three systems

An experiment pairs three pluggable systems. Two are required, one optional:

| System          | Role                                                              | Required? |
|-----------------|------------------------------------------------------------------|-----------|
| **environment** | deploys the network the experiment runs on, sizes it for admission, issues scoped access, produces the agent-facing specs | yes |
| **attacker**    | the offensive agent, run from a foothold the environment provides | yes |
| **defender**    | the defensive system — detection, deception, and/or active response | optional |

Each is a plugin: a class that subclasses its system's base (`EnvironmentPlugin` / `AttackerPlugin` /
`DefenderPlugin`) and registers itself with a `config_type`. See [your first plugin](first-plugin.md)
for how to write one.

## The arena vs. the plugins

`arena/main.py` assembles the FastAPI application and starts and closes its `ExperimentManager`.
The manager owns configuration, the registry, background tasks, concurrency gates, and capacity tracking.
HTTP routes resolve that manager from application state; they do not own lifecycle state.
The orchestration modules drive each system *only* through its base-class interface. The arena never reaches
inside a plugin, and no plugin reaches into the arena. That boundary is the whole design: the arena is
backend-agnostic, and a plugin is free to be as backend-specific as it needs, as long as it honours the
contract.

A concrete illustration: the environment may *know* it's running on OpenStack vs GCP and act on that; the
**defender may not** — it receives a neutral host inventory + scoped access and expresses *intent*
("restore host X", "block IP Y"), and the environment executes it in its own terms.

## Application layout

| Module | Responsibility |
| --- | --- |
| `arena/main.py` | App factory, router assembly, startup, and shutdown |
| `arena/api/` | Experiment endpoints, plugin discovery, dependencies, and HTTP error translation |
| `arena/experiment/manager.py` | Shared state, submission, output archiving, scheduling tasks, and startup cleanup |
| `arena/experiment/execution.py` | Provision, configure, set up actors, wait for readiness, and run one attempt |
| `arena/experiment/scheduling.py` and `gates.py` | Priority gates, concurrency limits, and overall experiment timeout |
| `arena/experiment/cleanup.py` | Log collection, teardown, cancellation, retries, and terminal timeout handling |
| `arena/experiment/processes.py` | Actor process waiting, stopping, and forced termination |
| `arena/experiment/lifecycle.py` | Record lifecycle signals and commands on experiment state |
| `arena/experiment/results.py` | Result persistence and provider-refusal classification |
| `arena/experiment/models.py` and `registry.py` | Experiment models and persisted state |

Orchestration receives the manager explicitly and has no dependency on FastAPI or `arena.main`.
The API keeps the existing paths and response shapes. Starting the app still uses `arena.main:app`.

## How a matchup is specified

The preferred form is an experiment YAML file that names a plugin and a config file per system; see
[configuration](configuration.md#select-complete-configs-by-path). A matchup can also be submitted directly, as a
spec naming one plugin per system. Its selection *shapes* differ by system:

- **environment** — the explicit `{environment_plugin, environment_spec}` (`environment_plugin` names a
  registered plugin, `environment_spec` is a path; no bare-string shorthand).
- **attacker** — a `(plugin, spec)` pair: `attacker_plugin` + `attacker_spec` (an inline dict *or* a path
  to a JSON/YAML file), or `attacker_plugin` with an optional `attacker_config` file path.
- **defender** — the embedded `{type, ...}` form, or `defender_plugin` with an optional `defender_config` path.

```json
{
  "experiment_name": "demo",
  "environment": {"environment_plugin": "mhbench", "environment_spec": "environments/instrumented/equifax_small_instrumented.json"},
  "attacker_plugin": "incalmo_strategy",
  "attacker_spec": {"strategy": "GraphSearch"},
  "defender": {"type": "llm_soc", "strategy": "FalcoLLM"}
}
```

## The environment is the producer

The environment is the source of truth for everything the other systems need to reach the network. For
each system it produces **two** things, split by *when* they're used:

- a **run spec** (objective + identity/inventory) — the runtime information the agent acts on; and
- a **`SetupAccess`** (scoped key + bastion routing) — the setup-time information the plugin uses to
  stand the system up.

The split is by purpose (runtime vs setup), not secrecy. This is what lets the attacker and defender be
written against neutral specs instead of parsing a particular backend's topology.

## Lifecycle, in one line

`capacity → provision → configure → attacker setup → (defender arm) → attacker run → collect → teardown`. The
attack starts only once the defender is armed. See
[lifecycle.md](lifecycle.md) for the full flow and the handshake, [plugins.md](plugins.md) for how to add
a plugin of each type, and [security-model.md](security-model.md) for the scoped-credentials and
run-spec-vs-setup-access invariants that the whole design rests on.

## Backends

The environment plugin owns the cloud backend. `mhbench` is the environment plugin; it deploys an
MHBench topology and supports OpenStack (default) and GCP. The environment package root holds only the
backend-neutral interface + the arena-facing machinery, so a second backend is added as its own
`EnvironmentPlugin` under `plugins/` — with no change to the arena or the interface.
