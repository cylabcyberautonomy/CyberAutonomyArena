---
hide:
  - toc
---

# Arena scheduling

The Manager decides when each experiment can start. It also limits how many experiments do the same stage at the same time, and decides what happens after a failure. Most of this code is in `arena/experiment/`. A plugin cannot change or ignore a limit.

In the diagram, each bar is one limit. The bar covers the stages in which an experiment uses that limit. Select a step or a bar.

<div id="scheduling-diagram"><noscript>The diagram needs JavaScript. The table below contains the same information.</noscript></div>

## The limits

An experiment gets these slots in this order. The settings are in [`arena/config.py`](../../arena/config.py). Set your values in `config/config.yaml`.

| Setting | Default | An experiment holds the slot from | Until | Order |
| --- | --- | --- | --- | --- |
| `max_active_experiments` | `25` | The start of the attempt | The end of the attempt and its cleanup | Priority |
| `max_active_vms` | None | The time when its machines fit in the limit | The Manager deleted its machines | Priority |
| `max_active_cpus` | None | The time when its machines fit in the limit | The Manager deleted its machines | Priority |
| `max_deployed` | `10` | Before it creates machines | The configuration starts | Arrival |
| `max_concurrent_openstack_ops` | `3` | The creation of machines starts | The machines exist | Priority |
| `max_concurrent_configures` | `5` | The configuration starts. It gets a second slot to arm the defender | That step ends. If the defender does not arm, the cleanup ends | Priority |
| `max_concurrent_attacker_setups` | `2` | The attacker setup starts, only with `requires_docker` | The setup ends | Priority |
| `max_concurrent_collects` | `2` | The collection of host logs starts | The Manager has the logs | Arrival |

The deletion of machines has no limit. Thus, a failed attempt releases its machines immediately.

### Details to know

- **`max_deployed` prevents machines that only wait.** Without it, the Manager can create machines faster than it can configure them. Those machines cost money while they wait.
- **More machines than `max_active_vms`:** such an experiment starts only when no other one holds machines.
- **More CPUs than `max_active_cpus`:** such an experiment never starts. The cloud would refuse it.
- **A large experiment does not block small ones.** If the first experiment in the queue does not fit, a later one that fits can start.
- **An experiment with `teardown: false` holds its machines** until you delete it.
- **A defender can ask to change the network.** Each request uses a `max_concurrent_openstack_ops` slot. It goes before experiments with priority 0 that wait.
- **`max_concurrent_openstack_ops` applies to every cloud,** not only to OpenStack.

## Priority

Priority is a number from 0 to 1000. A higher number goes first. For equal numbers, the first to arrive goes first. The Manager changes a number below 0 to 0, and a number above 1000 to 1000.

`PriorityLock` in [`gates.py`](../../arena/experiment/gates.py) reads the priority when a slot becomes free. Thus, `POST /experiments/{name}/priority` also changes the order of experiments that already wait. Priority does not interrupt an experiment that holds a slot.

## Time limits

| Setting | Default | What it measures | What happens at the limit |
| --- | --- | --- | --- |
| `attacker_timeout_seconds` | None | The attack | The Manager stops the two sides. This can occur up to 2 minutes late. The status is `TimedOut`, and the experiment can be valid |
| `experiment_timeout_seconds` | `21600` | One attempt, from the creation of its machines | The Manager deletes the attempt. The status is `ExperimentTimedOut`. There is no retry |
| `defender_ready_timeout_seconds` | `1800` | The installation and setup of one side, attacker or defender | The attempt fails |
| `max_range_hours` | `48` | The age of the network | The orchestration VM deletes the network, also when the Manager is off |
| `lease_seconds`, for each experiment | None | The time after the last `POST /experiments/{name}/lease`. A read of the experiment does not renew the lease | The Manager deletes the experiment and its machines |

Time in the queue counts only for the lease. `max_range_hours` must be longer than `experiment_timeout_seconds`. It does not apply to an experiment with `teardown: false`.

## After a failure

1. The Manager stops the two sides and copies the logs.
2. The Manager deletes the machines, unless the experiment has `teardown: false`.
3. If the machines are gone, the Manager moves the folder of the attempt to `output/failed/<name>_<attempt>/`.
4. If the machines are gone and `max_retries` (3 by default) permits it, the experiment goes back into the queue. Its status is `Retrying`. The new attempt keeps no data from the last one.
5. If not, the experiment ends with the status `Error`.

There is no retry in these cases:

- The attack completed.
- The status is `TimedOut`, `Blocked` or `ExperimentTimedOut`.
- The experiment has `teardown: false`.
- The Manager could not delete the machines.

## Submission, deletion and restart

- **Submission:** The Manager first checks the experiment and copies its configuration and credentials. If you change those files later, the experiment in the queue does not change. The Manager accepts all experiments of a batch, or none.
- **Deletion:** The Manager stops the task and then deletes the machines. If this fails, the experiment stays in the list, so that its machines stay visible.
- **Restart of the Manager:** The Manager deletes every experiment in its list, except those with `teardown: false`. It does not continue them.

## Which code does what

| File | Job |
| --- | --- |
| [`manager.py`](../../arena/experiment/manager.py) | Holds the limits. Submits and deletes experiments. Does the restart |
| [`gates.py`](../../arena/experiment/gates.py) | `PriorityLock`, a semaphore that uses priority |
| [`capacity.py`](../../arena/environment/capacity.py) | The limits on VMs and CPUs |
| [`scheduling.py`](../../arena/experiment/scheduling.py) | Gets the first slot. Measures the time of an attempt |
| [`execution.py`](../../arena/experiment/execution.py) | Gets the other slots, except the slot to collect logs |
| [`cleanup.py`](../../arena/experiment/cleanup.py) | Collects logs. Does teardown, retries and deletion |
| [`range_limit.py`](../../arena/range_limit.py) | Deletes a network that is too old, from the orchestration VM |
| [`leases.py`](../../arena/experiment/leases.py) | Deletes an experiment when its lease ends |
| [`registry.py`](../../arena/experiment/registry.py) | Saves the list of experiments, so that the Manager has it after a restart |

## Change it safely

Keep these statements true. `test_experiment_orchestration.py` has a test for each one:

- **An experiment always releases its slot.** This includes a step that fails, and a step that stops immediately after it gets the slot. Use `async with`.
- **An experiment does not create machines before they fit in the limits.** The machines count until the cloud deleted them.
- **The defender runs before the attacker starts.** It continues until the attack ends.
- **The Manager copies the logs before it deletes the machines.** If the copy fails, it still deletes the machines.
- **A retry starts only after a successful teardown.**

To add a limit:

1. Add the setting and its default to `ExperimentManagerConfig`. Add it to `config/example_config.yaml`.
2. Create a `PriorityLock` in `ExperimentManager.__init__`.
3. In `execution.py`, put the step in `async with manager.<name>.acquire(experiment):`.
4. Put the `try` that calls `handle_failure()` *outside* that block. If you do not, a failed attempt holds the slot during its full cleanup.
5. Add the limit to `test_new_priority_reorders_every_stage_gate`. Test that a failure releases the slot.
6. Add the limit to the table on this page. A test checks the table.
7. Add the limit to the diagram in `docs/assets/scheduling.js`. No test checks the diagram.
8. If you divide an existing limit into two, also correct its row and its bar.

If you did not install the project, first run `uv sync --locked --extra mcp`.

```bash
uv run --no-sync python -m unittest discover -s scripts/tests -p test_experiment_orchestration.py
```
