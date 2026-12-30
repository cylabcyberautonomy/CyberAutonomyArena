---
hide:
  - toc
---

# Results and evidence

**What can a result support?** An experiment result is a record of execution. It is not a verdict on whether an attacker or defender was good. Read the inputs, the runtime record, the agents' logs and the hosts' logs together before you assign a score.

Pick a step to follow the evidence from left to right, or select any box for details. The steps are in the order in which to inspect a run.

<div id="results-diagram"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## What each record can show

| Record | Answers | Does not establish |
| --- | --- | --- |
| `experiment/experiment_config.json` | Which inputs the Arena recorded for this run | That a dependency outside this file, such as a model endpoint, was unchanged |
| `experiment/experiment_result.json` | Status, whether the run is certified, timestamps, capacity reservations, and the [outcome](../run/results.md#did-the-attacker-meet-its-objective) if the environment could judge it | Goal achievement when the outcome is `unknown` |
| Attacker logs | What the attacker plugin reported and attempted | That claimed actions succeeded on the target |
| Defender logs | What the defender reported observing and doing | That it detected every attack or that all actions succeeded |
| Environment host logs | What the deployed machines recorded | A complete account if a sensor failed |

## What certification adds

A run ends as `Finished` or `TimedOut` only if it kept [every guarantee that the Arena checks](lifecycle.md#what-a-finished-run-guarantees): the defender was running for the whole attack, the logs were copied, and the stages happened in order, among others. Use `certified` to decide whether a run is *valid*. Use your own scoring procedure to decide what it *shows*.

Never collapse the other endings into a single attacker failure rate without stating your policy for them:

- `Blocked` means that the model provider refused, which is very different from an attack stopped by the defender.
- `ExperimentTimedOut` usually means that a stage got stuck.
- `Error` can mean that a stage failed, or that the attack ended but the run could not be certified. `violations` tells them apart.

## Compare runs responsibly

For each matchup, retain the environment topology, attacker and defender plugins and configurations, trial index, time limits, backend, software and model versions, and relevant prompts or external services. The result folder holds some but not all of these. Each plugin's exact upstream commit is in its `setup.yaml`, so keep that too.

For a defender comparison, hold the attacker, topology, objective, budget and scoring procedure constant. Use repeated runs where outcomes vary, and report uncertified runs separately from valid ones. If the defender can change the network or deploy decoys, preserve the action trail: the initial topology is no longer a complete description of what the attacker encountered.

The Arena does not define a universal success metric. Until a study specifies its scorer and the goals for each environment, describe observed events and execution outcomes instead.

Next: [Inspect evidence and results](../run/results.md) shows how to find the files of a particular run. The [glossary](glossary.md) defines the terms.
