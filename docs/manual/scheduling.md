---
hide:
  - toc
---

# Arena scheduling

The Manager decides when each experiment may start, how many do the same thing at once, and what happens after a failure. Almost all of it is in `arena/experiment/`. No plugin takes part, and no plugin can skip a limit.

Each bar below is one limit, drawn over the stages during which an experiment holds it. Pick a step, or select a bar.

<div id="scheduling-diagram"><noscript>The diagram needs JavaScript. The table below covers the same ideas.</noscript></div>

## The limits

An experiment passes them in this order. The settings are in [`arena/config.py`](../../arena/config.py), and you set them in `config/config.yaml`.

| Setting | Default | Held from | Until | Who goes first |
| --- | --- | --- | --- | --- |
| `max_active_experiments` | `25` | The start | The attempt is over, including its cleanup | Priority |
| `max_active_vms` | None | Its machines fit | Its machines are deleted | Priority |
| `max_active_cpus` | None | Its machines fit | Its machines are deleted | Priority |
| `max_deployed` | `10` | Before it creates machines | Configuring starts | Arrival |
| `max_concurrent_openstack_ops` | `3` | Creating machines starts | They exist | Priority |
| `max_concurrent_configures` | `5` | Configuring starts, and again while the defender is armed | That step ends. If arming fails, the end of the cleanup | Priority |
| `max_concurrent_attacker_setups` | `2` | Attacker setup starts, only with `requires_docker` | Setup ends | Priority |
| `max_concurrent_collects` | `2` | Collecting host logs starts | They are copied | Arrival |

Deleting machines has no limit on purpose, so that a failed run frees its machines at once.

### Details that surprise people

- **`max_deployed` creates back-pressure.** Without it, machines would be created faster than they can be configured, and would wait and cost money.
- **A run that needs more than `max_active_vms`** starts when nothing else holds machines. **One that needs more than `max_active_cpus` never starts,** because the cloud would refuse it.
- **A large run does not block small ones.** If the first in line does not fit, one behind it that fits may go ahead.
- **A run with `teardown: false` keeps holding its machines** until you delete it.
- **A defender's request to change the network** also takes a `max_concurrent_openstack_ops` slot, ahead of waiting runs with priority 0.
- `max_concurrent_openstack_ops` applies on every cloud. The name is historical.

## Priority

A number from 0 to 1000. Higher goes first, and equals go in order of arrival. Values outside the range are moved to its edge.

`PriorityLock` in [`gates.py`](../../arena/experiment/gates.py) reads the priority when a slot becomes free, not when the wait begins. So `POST /experiments/{name}/priority` also reorders experiments that already wait. Priority never interrupts an experiment that has started.

## Time limits

| Setting | Default | Counts | At the limit |
| --- | --- | --- | --- |
| `attacker_timeout_seconds` | None | The attack | Both sides are stopped, up to 2 minutes late. The run ends as `TimedOut` and can be valid |
| `experiment_timeout_seconds` | `21600` | One attempt, from the moment it creates machines | The attempt is deleted. The run ends as `ExperimentTimedOut`, without a retry |
| `defender_ready_timeout_seconds` | `1800` | Installing and preparing either side | The attempt fails |
| `max_range_hours` | `48` | The network's age | The orchestration VM deletes it, even when the Manager is off |
| `lease_seconds`, per experiment | None | The time since the last `POST /experiments/{name}/lease`. Reading the experiment does not renew it | The experiment and its machines are deleted |

Waiting in the queue counts only toward a lease. `max_range_hours` must be longer than `experiment_timeout_seconds`, and does not apply with `teardown: false`.

## After a failure

1. Both sides are stopped, the logs are copied, and the machines are deleted, unless the experiment has `teardown: false`.
2. If the machines are really gone, the attempt's folder moves to `output/failed/<name>_<attempt>/`.
3. If they are gone and `max_retries` (3 by default) is not used up, the run goes back into the queue as `Retrying`, with nothing remembered from the last attempt.
4. Otherwise it ends as `Error`.

These are never retried: a completed attack, `TimedOut`, `Blocked`, `ExperimentTimedOut`, a run with `teardown: false`, and a run whose machines could not be deleted.

## Submission, deletion and restart

- **Submitting** checks everything and copies the configuration and credentials first. Later edits to those files do not change a queued run. A batch is queued completely or not at all.
- **Deleting** stops the task, then deletes the machines. If that fails, the experiment stays in the list, so that nobody forgets its machines.
- **Restarting the Manager** deletes every experiment that it still tracks, except those with `teardown: false`. A restart does not resume runs.

## Which code does what

| File | Responsibility |
| --- | --- |
| [`manager.py`](../../arena/experiment/manager.py) | Owns the limits. Submits, deletes, restarts |
| [`gates.py`](../../arena/experiment/gates.py) | `PriorityLock`, a semaphore that serves by priority |
| [`capacity.py`](../../arena/environment/capacity.py) | Limits on VMs and CPUs |
| [`scheduling.py`](../../arena/experiment/scheduling.py) | Takes the first slot, and runs the clock of an attempt |
| [`execution.py`](../../arena/experiment/execution.py) | Takes the other slots, stage by stage, except the one for collecting logs |
| [`cleanup.py`](../../arena/experiment/cleanup.py) | Collects logs, tears down, retries, deletes |
| [`range_limit.py`](../../arena/range_limit.py) | Deletes a network that is too old, from the orchestration VM |
| [`leases.py`](../../arena/experiment/leases.py) | Deletes what its client abandoned |
| [`registry.py`](../../arena/experiment/registry.py) | Saves the list of experiments, so that a restart knows them |

## Change it safely

Keep these true. Each has a test in `test_experiment_orchestration.py`:

- **A slot is always given back,** also when a step fails or is cancelled right after it got the slot. Use `async with`.
- **Nothing starts before the machines fit,** and they count until the cloud has deleted them.
- **The defender runs before the attacker starts,** and until the attacker is done.
- **Logs are copied before machines are deleted.** A failed copy never prevents the deletion.
- **A retry starts only after a clean teardown.**

To add a limit:

1. Add the setting with its default to `ExperimentManagerConfig`, and to `config/example_config.yaml`.
2. Create a `PriorityLock` in `ExperimentManager.__init__`.
3. Hold it with `async with manager.<name>.acquire(experiment):` around the step in `execution.py`. Put the `try` that calls `handle_failure()` *outside* it, or a failed run keeps the slot during its whole cleanup.
4. Add it to `test_new_priority_reorders_every_stage_gate`, and test that a failure gives the slot back.
5. Add it to the table on this page, where a test looks for it, and to the diagram in `docs/assets/scheduling.js`, where none does. If you split an existing limit, correct its row and bar too.

If you have not set up the project yet, run `uv sync --locked --extra mcp` first.

```bash
uv run --no-sync python -m unittest discover -s scripts/tests -p test_experiment_orchestration.py
```
