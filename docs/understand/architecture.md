# Architecture

The Arena is the control plane for a run. The environment plugin owns provisioning and access to the deployed network; the attacker and defender plugins own their respective systems. The [System map](system-map.md) shows the deployment and communication paths in detail. This page explains who makes each decision.

| Component | Owns | Boundary |
| --- | --- | --- |
| Arena Manager | Submission, registry, scheduling, concurrency, stage order, time limits, validity checks and run state | Calls plugin interfaces; does not implement a particular attacker, defender or cloud backend |
| Environment plugin | Capacity estimate, provisioning, configuration, access, host log collection and teardown | Converts neutral requests into backend-specific operations |
| Attacker plugin | Foothold size, preparation, attacker process and its own logs | Receives its environment view and setup access |
| Defender plugin | Box size, arming, monitoring or response, and its own logs | Receives its environment view and setup access |

## Where each part runs

| Part | Runs on |
| --- | --- |
| Arena Manager, dashboard and MCP server | Your computer |
| Environment plugin | The orchestration VM, a Linux VM that you provide |
| Attacker plugin and its tool | The attacker foothold, inside the experiment's network |
| Defender plugin and its tool | The defender box, isolated from the attacker |

The Manager reaches all of them over SSH and copies the plugin code to where it runs. The orchestration VM is neither an attacker nor a defender host, and it outlives the experiments. The Manager's records and the activity on the network are therefore different sources of evidence.

The environment plugin knows which backend it is provisioning. The attacker and defender do not: they receive neutral specifications. A defender that wants to restore a host or add a decoy asks the environment, which carries it out in its own terms if it supports such requests.

## Where the code is

| Module | Responsibility |
| --- | --- |
| [`arena/main.py`](../../arena/main.py) | Assembles the HTTP application; starts and stops the Manager |
| [`arena/api/`](../../arena/api) | HTTP endpoints |
| [`arena/composition.py`](../../arena/composition.py) | Turns experiment files into a full configuration |
| [`arena/experiment/manager.py`](../../arena/experiment/manager.py) | Submission, shared state and startup cleanup |
| [`arena/experiment/execution.py`](../../arena/experiment/execution.py) | Drives one attempt through its stages |
| [`arena/experiment/guarantees.py`](../../arena/experiment/guarantees.py) | The conditions that a certified run must meet |
| [`arena/experiment/scheduling.py`](../../arena/experiment/scheduling.py), [`gates.py`](../../arena/experiment/gates.py) | Priorities, concurrency and the overall time limit |
| [`arena/experiment/cleanup.py`](../../arena/experiment/cleanup.py) | Log collection, teardown, cancellation and retries |
| [`arena/experiment/results.py`](../../arena/experiment/results.py) | Writes the runtime record |

## A run is a sequence, not a single process

Provisioning can be slow, defender arming may take additional time, and collection needs to finish before machines disappear. Those stages have different owners and failure modes. The Arena records experiment status as well as separate environment, attacker and defender lifecycle signals. See [Experiment lifecycle](lifecycle.md) before using a single status field to diagnose a failure.

## Where to inspect behavior

| Question | Start with |
| --- | --- |
| Which plugins and settings were submitted? | `experiment/experiment_config.json` |
| Did deployment or configuration fail? | `experiment/experiment.log`, and `environment/experiment/mhbench.log` for MHBench |
| Did the defender arm before the attacker started? | `ready_at` and `started_at` in `experiment/experiment_result.json` |
| What did the agents do? | The `attacker/` and `defender/` folders |
| What did the hosts record? | The `environment/environment/` folder |
| How did the run end, and is it valid? | `status`, `certified` and `violations` in `experiment/experiment_result.json` |

[Results and evidence](results.md) explains the limits of each record; [Isolation and access](security.md) explains the trust boundaries.
