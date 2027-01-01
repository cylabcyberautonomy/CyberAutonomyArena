---
hide:
  - toc
---

# 3. Schedule and monitor

You submit experiments and the Arena queues them. Each one starts as soon as there is room. You cannot set a start time.

Pick a step to follow an experiment through the queue.

<div id="guide-experiments"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## Describe an experiment

```yaml title="config/experiments/my_run.yaml"
defaults:
  - environment: mhbench
  - attacker: cai_llm
  - defender: vigil        # leave out to run without a defender
  - _self_
experiment:
  experiment_name: my_run
environment:
  experiment_config: ../../arena/environment/plugins/mhbench/example_config_gcp.json
attacker:
  experiment_config: ../../arena/attacker/plugins/cai/example_config.json
defender:
  experiment_config: ../../arena/defender/plugins/vigil/example_config.json
```

An environment, an attacker and a name are required. The environment's config also selects the network to build. These go under `experiment`:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `experiment_name` | Required | A name that no other run uses |
| `trial` | `0` | A number to label repeats |
| `priority` | `0` | From 0 to 1000. Higher goes first. You can change it while the experiment waits |
| `teardown` | `true` | `false` keeps the VMs afterwards. They cost money until you delete the experiment |
| `overwrite` | `false` | `true` cancels and replaces a run with the same name |
| `lease_seconds` | None | Delete the experiment if whoever submitted it stops renewing it |

## Submit it

First [set up the Manager](../run/configuration.md) and run `gcloud auth login`. The Arena records who submits each experiment.

| Use | When |
| --- | --- |
| [Dashboard](../run/dashboard.md) | You want a form. It submits every combination of the attackers, defenders and environments that you pick |
| [MCP server](../mcp.md) | You have experiment files, or want an AI assistant to submit them |

## Limits

Set these in `config/config.yaml`.

**How many run at once**

| Setting | Default | Limits |
| --- | --- | --- |
| `max_active_experiments` | `25` | Experiments in progress. Use `1` to run them one at a time |
| `max_active_vms` | None | VMs across all experiments. An experiment that needs more than this runs alone |
| `max_active_cpus` | None | CPUs across all experiments, for Google Cloud's quota. An experiment that needs more than this never starts |
| `max_concurrent_openstack_ops` | `3` | Experiments creating their VMs at the same time, on any cloud |
| `max_deployed` | `10` | Experiments that are creating their VMs, about to, or waiting for them to be configured |

**How long they run**

| Setting | Default | Limits |
| --- | --- | --- |
| `attacker_timeout_seconds` | None | The attack. The run then ends as `TimedOut` |
| `experiment_timeout_seconds` | `21600` | One whole attempt, from the start of the build. The default is 6 hours; `null` means no limit. The run then ends as `ExperimentTimedOut` |
| `max_retries` | `3` | New attempts after a failure, each on a new network. Reaching a time limit is not retried |

Time in the queue does not count toward either time limit.

## Monitor it

| | Manager | Monitor |
| --- | --- | --- |
| **Whose experiments** | Yours: the ones submitted to your Manager | Everyone's, in one shared Google Cloud project |
| **Progress and status** | Yes, and why a run failed | No. It only shows whether the VMs are up |
| **Logs** | Yes | No |
| **Resources** | VMs, CPUs and memory that each run reserved | VMs, their machine types and how busy their CPUs are |

**Open the Manager** in one of these ways:

- [Dashboard](../run/dashboard.md): every run with its status and files, refreshed every five seconds.
- `curl localhost:8000/experiments/my_run`: everything about one run, including the resources it reserved.
- `output/my_run/`: the logs of the attacker, defender and hosts. Failed attempts move to `output/failed/`.

**Open the [Monitor](../monitor.md)** with `uv run python -m monitor --project <project>`. It does not cover OpenStack.

The Manager shows one of these statuses:

| Status | Meaning |
| --- | --- |
| `Queued` | Waiting for room |
| `Deploying` `Deployed` `Configuring` | Building the network |
| `Configured` | Installing the attacker and defender |
| `Running` | The attack is under way, or its logs are being collected |
| `Retrying` | An attempt failed. The next one is about to start |
| `Finished` `TimedOut` | The attack ended, and the run is valid |
| `Blocked` | The attacker's AI provider refused to continue |
| `ExperimentTimedOut` `Error` | The run failed, or is not valid |

`Finished` does not mean that the attack succeeded. [Read the logs](../run/results.md) to find out.

To stop a run and delete its VMs: `curl -X DELETE localhost:8000/experiments/my_run`
