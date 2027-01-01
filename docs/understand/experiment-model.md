---
hide:
  - toc
---

# The experiment model

**What makes up one matchup and one run?** An Arena experiment brings together three independently selected systems: an environment, an attacker, and optionally a defender. The environment builds the network and supplies each participant with its own view and access. The Arena drives their lifecycle and records what happened.

Pick a step to see how a specification becomes a run and then a result, or select any box for details.

<div id="experiment-model"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## Specification, run and attempt

The three choices are independent, which matters when you compare systems. You can hold the environment and attacker constant while changing the defender; the Arena does not need to know how either defender is implemented.

| Input | What it selects | Required |
| --- | --- | --- |
| Environment | A plugin and its configuration, including the topology to deploy | Yes |
| Attacker | A plugin and its configuration | Yes |
| Defender | A plugin and its configuration | No |

The *experiment specification* is the submitted input. An *experiment run* is one execution of that input. A run has its own status, timestamps, deployed environment, logs, and result record. The `trial` field can label repeated runs, but a repeated trial is still a distinct execution, with a name of its own.

A run may take several *attempts*. When one fails, the Arena deletes its machines and starts again from nothing, up to `max_retries` times.

## What the Arena standardizes

The Arena chooses plugins, validates their configurations, waits for capacity, sequences provisioning and execution, enforces time limits, collects logs, and tears the environment down. It calls each plugin through a common interface. An environment plugin translates the common operations into its own cloud and network operations; attacker and defender plugins translate them into their own agents and tools.

It also checks each run as it goes, and only [certifies](lifecycle.md#what-a-finished-run-guarantees) one that kept every guarantee.

This does **not** imply that arbitrary plugins expose identical capabilities, use equal compute, or produce scientifically comparable scores. Each attacker and defender declares the size of its own machine, for example. Check the selected objectives, plugin versions, and the measurement procedure before drawing conclusions. See [Results and evidence](results.md).

## Two views of the same environment

The environment plugin supplies each side with an agent-facing *run specification* and setup-time *access information*. The former conveys what the agent is to do and the network facts it is allowed to know. The latter tells trusted plugin setup code how to reach its assigned machines, including its scoped credential and routing details. The separation expresses purpose and phase; it is not a claim that a run specification is a security boundary. [Isolation guarantees](../manual/isolation.md) explains what the credential scope does and does not establish.

The attacker is told its objective and its foothold. The defender is told its objective, its box, and the hosts and subnets that it protects.

The Arena checks that a pairing can work before either side is set up. A defender needs an environment that builds its box, and one that changes the network during the attack needs an environment that supports it.

## A concrete matchup

The usual form is an experiment YAML file, which names a config file for each plugin; [Configure the Arena](../run/configuration.md#3-the-experiment) shows one. The Arena also accepts the same choices directly as JSON, which is what the dashboard sends:

```json
{
  "experiment_name": "first-matchup",
  "environment": {
    "environment_plugin": "mhbench",
    "environment_spec": "environments/instrumented/equifax_small_instrumented.json"
  },
  "attacker_plugin": "incalmo_strategy",
  "attacker_spec": {"strategy": "GraphSearch"},
  "defender": {"type": "llm_soc", "strategy": "FalcoLLM"}
}
```

`attacker_spec` can also be the path of a JSON or YAML file. Here `environment_spec` is the topology, a file in the MHBench checkout on the orchestration VM. The topology describes the network. The experiment selects that network and the two agents. These are different documents with different responsibilities.

Next: [Experiment lifecycle](lifecycle.md) shows when each selected system acts.
