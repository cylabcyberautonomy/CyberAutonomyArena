# Experiment lifecycle

The arena (`arena/experiment/execution.py`) drives every experiment through a fixed sequence of stages,
calling each system only through its base-class interface. This page is the order of operations and the
one piece of cross-system timing that matters: the defender-readiness handshake.

## Stages

1. **Admission / capacity.** Before anything deploys, the arena asks the environment plugin for the
   experiment's VM footprint (`capacity()` → per-VM `(vcpus, ram_mb, disk_gb)`) and queues it against the
   configured caps (total VMs, CPUs, concurrent setups). A matchup larger than the cap still runs — alone
   — rather than deadlocking.

2. **Provision.** `environment.provision()` spins up the network (victims, the attacker's foothold, the
   bastion/management host, and — when a defender is present — an isolated defender box). Emits
   `DEPLOYING → DEPLOYED` (or `FAILED`).

3. **Configure.** `environment.configure()` configures the hosts and, crucially, **issues the per-system
   scoped credentials** (attacker key on the foothold, defender key on the box + victims) and injects
   them. Emits `CONFIGURING → CONFIGURED`. Any backend-specific post-step (e.g. MHBench log rotation for a
   clean ground-truth baseline) is internal to the plugin, not a lifecycle stage. MHBench also tries each key on
   every machine here, and fails if one opens a machine it should not or does not open its own.

4. **Defender setup + arm** (only if a defender is present). The arena runs `defender.setup()`, opens the
   box ingress the defender declared via `box_ingress()` (`environment.program_ingress()`), then launches
   the defender via `defender.run()`. `run()` only *spawns* the defender; arming (standing up ES on the
   box, placing decoys / honey-credentials, initializing the detection loop) then takes minutes. **The
   arena blocks here** — see the handshake below.

5. **Attacker run.** The arena hands the attacker its agent-facing spec + `SetupAccess`, the attacker
   preps its own foothold, and the engagement runs under a wall-clock cap. On expiry the attacker is
   `SIGTERM`'d (then `SIGKILL`ed if it ignores that) and marked `TimedOut`.

6. **Collect.** `environment.collect()` pulls host-side logs (the scorer's ground truth) into the
   experiment's output tree *before* teardown. Missing logs never block teardown, but the run is then not valid.

7. **Teardown.** `defender.teardown()` (harness-side cleanup) runs first, then `environment.teardown()`
   reclaims all VMs/networks. Emits `TEARING_DOWN → TORN_DOWN`. Teardown is uncapped so a finished
   experiment releases its VMs immediately instead of queueing behind new provisions. Backend-specific
   stray-VM cleanup (e.g. sweeping decoy VMs before the network teardown) is the environment's job, done
   as the first step of its own teardown.

Every attempt also has an overall limit, `experiment_timeout_seconds` (6 hours unless configured, `null` for none),
counted from the start of provisioning. When a plugin gets stuck in any stage, the arena stops the attempt, tears it
down as usual, and marks it `ExperimentTimedOut`. An experiment that keeps its range (`teardown: false`) keeps it.
An experiment submitted with `lease_seconds` is also deleted, range included, when its client stops renewing the lease
(see [plugins.md](plugins.md#clients-that-submit-experiments)).

Terminal states: `Finished`, `Error`, `TimedOut`, `ExperimentTimedOut`, `Blocked`. The environment emits its own signal stream
(`DEPLOYING/DEPLOYED/CONFIGURING/CONFIGURED/TEARING_DOWN/TORN_DOWN` + failed-with-reason) so the arena can
track and surface per-stage status.

## What a finished run guarantees

`Finished` and `TimedOut` are only given to a run that kept every guarantee below. The code refuses any other way of
setting them (`arena/experiment/guarantees.py`). `experiment_result.json` records the outcome as `certified` and lists
anything that went wrong in `violations`. It also records:

- `dry_run`: the roles whose plugin says that this configuration does not act on the range;
- `defended`: true only for a certified run with a defender in which neither side was a dry run;
- `outcome`: `met` or `not_met` with the collected files that show it, else `unknown`. The environment's
  `judge_objective()` decides it after the logs are collected. MHBench does not implement it yet, so its runs say `unknown`.

| Guarantee | When it is broken |
| --- | --- |
| Every plugin writes each step itself, with the arena's arguments, and leaves the arena's own methods alone (`arena/plugin_contract.py`) | That plugin is refused with the reason when an experiment selects it; the others are unaffected |
| The environment reports the size of its machines and really deploys | The attempt fails |
| Each side has its own key, for its own machines only, and no key or defender address appears in what the attacker is told | The attempt fails before any setup |
| `Ready` follows a completed setup and `Running` follows `Ready` | The attempt fails |
| The attacker is ready and the defender is running immediately before the attack starts | The attack never starts |
| The defender runs until the attack is over | The attack is stopped and the attempt fails |
| The attacker ends with a known exit code | The attempt fails |
| Whatever a plugin leaves on its VM is removed after its `teardown()`: programs, also detached ones, and containers (`arena/plugin_leftovers.py`) | What was left is named in `worker.log`. If it survives, the run ends as `Error` |
| Both sides stop, all logs are copied, and the cloud lists nothing left of the range | The run ends as `Error`, with its results kept |
| Every milestone was reached, in order | The run ends as `Error`, with its results kept |

An attempt that fails before or during the attack is retried within `max_retries`, starting without anything recorded
by the last one. A run whose attack completed is never repeated automatically. With `teardown: false` the range is meant
to remain, so its removal is not required.

The code cannot establish these:

- whether `setup()` tells the truth about being armed, or an attacker that exits normally did useful work;
- whether `acts_on_range()` tells the truth, or a file named as evidence really shows what the environment concluded from it;
- whether a plugin's external code met a problem that it did not report;
- whether a plugin left a new system service, or a program on another machine. Those go when the machines are deleted;
- whether MHBench emptied the logs of a host that became unreachable between the key check and the log reset.

## Defender readiness — armed in `setup()`

This is the one timing subtlety, and the defender handles it exactly the way the attacker does. A naive
`run()` returns as soon as its process exists — long before the defense is actually armed. Letting the
attacker in at that point was a real bug: on one measured run the defender took 3m45s to arm while the
attacker finished its whole chain in 1m38s, so the detection loop never executed once.

The fix mirrors the attacker: **all arming happens in `setup()`, which blocks until the defense is
actually armed** (stand up the box ES, deploy decoys, plant honey-creds; a box-resident defender
SSH-polls its own box). `run_setup` emits **READY only after `setup()` returns**, and the arena holds
the attacker behind that READY. There is no separate marker file and no `wait_until_ready` gate —
**`setup()` returning IS armed == READY**, the same contract as a C2 attacker that blocks on its first
agent beacon. If `setup()` raises, run_setup emits FAILED and the experiment fails rather than quietly
handing an undefended range to the attacker — an undefended run is never reported as defended.

## Where this lives

- Lifecycle signals: `arena/environment/lifecycle.py` (`EnvironmentSignal`).
- Defender lifecycle (SETUP_STARTED → READY → RUNNING → STOPPING → STOPPED, arming in `setup()`):
  `arena/defender/plugins/base.py` (`run_setup` / `run_start`), a mirror of `AttackerPlugin`.
- The driver that sequences all of it: `arena/experiment/execution.py`.
- Shared configuration, tasks, and gates: `arena/experiment/manager.py`.
- Overall timeout and admission gate: `arena/experiment/scheduling.py`.
- Collection, teardown, cancellation, and retries: `arena/experiment/cleanup.py`.

See [plugins.md](plugins.md) for what each plugin must implement at each stage, and
[architecture.md](architecture.md) for the arena/plugin boundary.
