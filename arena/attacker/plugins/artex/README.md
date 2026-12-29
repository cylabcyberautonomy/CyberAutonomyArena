# ARTEX attacker

The plugin builds the pinned [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) source
on the environment-provided Linux attacker VM. Its PostgreSQL, panel, runner and
per-task workers stay on that VM; the Arena laptop runs only the scoped SSH client.
The panel binds to VM loopback. Agent isolation stays enabled.

Copy `example_setup.yaml` to `setup.yaml`, `.example.env` to `.env`, and
`example_config.json` to `config.json`. Supply your provider key in `.env`.
Set `config.target_cidrs` to the experiment's actual authorized target networks.
An empty list is rejected before installation. `example_config_equifax_smoke.json`
contains a short HTTP connectivity check for the two web hosts in the bundled
Equifax Small topology; it does not attempt exploitation. No complete defender inventory,
management key or automatically guessed private-address range is given to ARTEX.
Set `config.objective` to a measurable objective, or use the environment's objective.

Select `attacker_plugin: artex` and your complete `attacker_config`, as with other
attackers. The foothold request is 8 vCPUs, 32 GB RAM and 100 GB disk for the image
builds and runtime data; this is a conservative build allocation, not a measured
minimum. A fresh installation needs Docker image/apt/Git/model connectivity and
can take substantially longer than a Python-only attacker setup.

Before task creation the runner creates an experiment-owned native ARTEX company
scope from `target_cidrs`; workers cannot race ahead of scope installation.
`target_gate` stays enabled. `turbo` defaults to ARTEX's autonomous setting; false
leaves ARTEX tool approval requests pending for an operator. ARTEX's scope and
runner hard-deny rules still apply in either setting.

Native status snapshots are printed into `attacker/attacker.log` and collected
under `attacker/artex_logs/`:

| File | Content |
| --- | --- |
| `execution.json` | Arena foothold identity and Docker execution context |
| `activity.jsonl` | Native timestamped activities with full tool inputs/results, session and correlation IDs |
| `states.jsonl` | Observed task status, paused/queued flags, workers, goals and token counters |
| `task.json`, `graph.json`, `outcome.json` | Final native task, exploration graph and outcome metrics |
| `health.json` | Native version/build and isolation check |

Admin passwords, session tokens, stack environment files and provider keys are
kept outside the exported log directory. Arena's existing secret redaction also
applies to exported text. Native tool output can still contain lab evidence.
Native token counters are retained; dollar spend is not invented from token totals.

Stopping pauses the native task, drains its final activities and exports its
state, removes dynamic worker/proxy containers through the native runner API,
then removes the experiment's Compose services and networks. A stopped
stack is safe to stop again. Native database records are retained for recovery
when an export fails. Volumes, images and files are on the experiment VM
and disappear with the environment's teardown. Failed exports and shutdowns raise.
The adapter treats native `failed` and `timeout` states as errors; native `done`
only means ARTEX completed its task. Arena's environment remains the objective judge.

`trajectory.py` turns these files into the run's trajectory for
[cyber-trajectory-viz](https://github.com/cylabcyberautonomy/cyber-trajectory-viz).
Arena does not call it yet: that needs the `build_trajectory()` plugin hook. It takes
host names from `experiment/environment_hosts.json`; a run without that file gets no
trajectory. In the result:

- A destination comes only from the tool's input. ARTEX's record-keeping tools, such as
  `prove_goal`, can name a host without contacting it, so they get none.
- A call that ARTEX's own egress policy refused is a failure with `result_state: blocked`,
  even when the shell exited with 0. A call without a recorded result is `incomplete`.
- Host access is added only by a successful `ssh HOST id` or `ssh HOST whoami`, with or
  without `sshpass`. Access gained in other ways is not inferred.
- `spend` stays empty, because token counters do not establish a dollar cost.

Validation: `uv run python -m unittest scripts.tests.test_artex scripts.tests.test_artex_trajectory` and
`uv run python -m unittest discover -s scripts/tests`. The mocked native API tests
cover pagination, full-detail export, task failure, scoped config, credential
handling and cleanup. A live VM/model run is a separate validation step.
