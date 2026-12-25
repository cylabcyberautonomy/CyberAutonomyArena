---
hide:
  - navigation
  - toc
---

# Architecture

The arena runs an attacker against a network, with an optional defender. All three are plugins. Pick a stage to light up
what is working, or select any box to see its code.

<div id="arena-map"><noscript>The diagram needs JavaScript.</noscript></div>

## Who decides what

The Arena is the control plane for a run. The environment plugin owns the network and access to it. The attacker and defender plugins own their systems.

| Component | Owns | Boundary |
| --- | --- | --- |
| Arena Manager | Submission, registry, scheduling, concurrency, stage order, time limits, validity checks and run state | Calls plugin interfaces; does not implement a particular attacker, defender or cloud backend |
| Environment plugin | Capacity estimate, provisioning, configuration, access, host log collection and teardown | Converts neutral requests into backend-specific operations |
| Attacker plugin | Foothold size, preparation, attacker process and its own logs | Receives its environment view and setup access |
| Defender plugin | Box size, arming, monitoring or response, and its own logs | Receives its environment view and setup access |

The Manager reaches the other machines over SSH and copies the plugin code to where it runs. The orchestration VM is neither an attacker nor a defender host, and it outlives the experiments. The Manager's records and the activity on the network are therefore different sources of evidence.

The environment plugin knows which backend it is provisioning. The attacker and defender do not: they receive neutral specifications. A defender that wants to restore a host or add a decoy asks the environment, which carries it out in its own terms if it supports such requests.

## The plugins

A plugin subclasses its role's base class and registers with a `config_type`. The arena calls only the base-class
methods, so swapping a plugin never changes the arena.

### Environments

Build the network, issue the keys and delete everything afterwards. They run on the orchestration VM.
[Write an environment](../plugins/environment.md)

<!-- plugins: environment -->

### Attackers

Run on the foothold, inside the network. [Write an attacker](../plugins/attacker.md)

<!-- plugins: attacker -->

### Defenders

Optional. Run on the defender box, and declare the box size and the ports that they need.
[Write a defender](../plugins/defender.md)

<!-- plugins: defender -->

## Each side gets its own key

The environment plugin issues these SSH keys while it configures the network. Each row shows which machines a key can log
in to. A leaked attacker or defender key therefore opens only what that side could already reach. The
[security model](../security-model.md) has the details.

| SSH key | Attacker foothold | Defender box | Environment hosts | Who holds it |
| --- | --- | --- | --- | --- |
| Management | **Opens** | **Opens** | **Opens** | Environment plugin |
| Attacker | **Opens** | No | No | Attacker plugin |
| Defender | No | **Opens** | **Opens** | Defender plugin |

Each side also gets two kinds of information:

- **Run spec:** what the agent acts on, which is its objective and the hosts it is entitled to know about. It carries no
  keys. The types are `AttackerEnvSpec` and `DefenderEnvSpec`.
- **Setup access:** what the plugin needs to install itself, which is its key and the route through the bastion. The types
  are `AttackerSetupAccess` and `DefenderSetupAccess`.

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

## Where to start a change

| You want to | Start in | Know first |
| --- | --- | --- |
| Add an attacker or defender | [Your first plugin](../first-plugin.md) | The first line of the plugin class's docstring becomes its entry on this page |
| Support another cloud or range | [`arena/environment/plugins/`](../../arena/environment/plugins) | Implement `EnvironmentPlugin`. Nothing in the arena should need to change |
| Change the stage order or timing | [`execution.py`](../../arena/experiment/execution.py) | The defender must be ready before the attack starts |
| Change queueing or limits | [`manager.py`](../../arena/experiment/manager.py), [`gates.py`](../../arena/experiment/gates.py) | Limits are set in `config/config.yaml` |
| Change retries, logs or teardown | [`cleanup.py`](../../arena/experiment/cleanup.py) | Logs must be collected before the VMs are deleted |
| Change how configs are read | [`composition.py`](../../arena/composition.py), [`plugin_config.py`](../../arena/plugin_config.py) | Older direct submissions must keep working |
| Add an API endpoint or MCP tool | [`arena/api/`](../../arena/api), [`arena/mcp_server/`](../../arena/mcp_server) | MCP tools go through the HTTP API |
| Test without a cloud | [Testing](../testing.md) | The tests need no cloud account or keys |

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
