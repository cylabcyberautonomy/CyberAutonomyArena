# The experiment model

An Arena experiment brings together three independently selected systems: an environment, an attacker, and optionally a defender. The environment builds the network and supplies each participant with its own view and access. The Arena drives their lifecycle and records what happened.

This distinction matters when you compare systems. You can hold the environment and attacker constant while changing the defender; the Arena does not need to know how either defender is implemented.

| Input | What it selects | Required |
| --- | --- | --- |
| Environment | A plugin and a topology specification to deploy | Yes |
| Attacker | A plugin and its configuration | Yes |
| Defender | A plugin and its configuration | No |

The *experiment specification* is the submitted input. An *experiment run* is one execution of that input. A run has its own status, timestamps, deployed environment, logs, and result record. The `trial` field can label repeated runs, but a repeated trial is still a distinct execution. [Configuration](../run/configuration.md) shows the input shape.

## What the Arena standardizes

The Arena chooses plugins, validates their configurations, reserves capacity, sequences provisioning and execution, enforces time limits, collects logs, and tears the environment down. It calls each plugin through a common interface. An environment plugin translates the common operations into its own cloud and network operations; attacker and defender plugins translate them into their own agents and tools.

The Arena's interface allows different combinations to run under the same lifecycle. It does **not** imply that arbitrary plugins expose identical capabilities, use equal compute, or produce scientifically comparable scores. Check environment capabilities, the selected objectives, plugin versions, and the measurement procedure before drawing conclusions. See [Results and evidence](results.md).

## Two views of the same environment

The environment plugin supplies each side with an agent facing *run specification* and setup time *access information*. The former conveys what the agent is to do and the network facts it is allowed to know. The latter tells trusted plugin setup code how to reach its assigned machines, including its scoped credential and routing details. The separation expresses purpose and phase; it is not a claim that a runtime spec is a security boundary. [Isolation and access](security.md) explains what the credential scope does and does not establish.

For the deployed `mhbench` environment in the archived implementation, the attacker starts at a foothold, and a configured defender requires a defender box. The runner checks that the environment supplies that box; a defender that requests dynamic topology actions also needs an environment that supports them. Other environment plugins can implement the same contract differently.

## A concrete matchup

This is a shape example, based on the archived implementation; plugin names and spec paths must be checked against your installation before running it.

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

The environment specification describes the network. The experiment specification selects that network and the two agents. These are different documents with different responsibilities. For a worked example checked against the saved source, use the [configuration guide](../run/configuration.md). Verify the current schema before publication.

Next: follow the [experiment lifecycle](lifecycle.md) to see when each selected system acts.
