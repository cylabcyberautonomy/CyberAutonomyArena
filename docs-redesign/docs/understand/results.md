# Results and evidence

An experiment result is a record of execution. It is not a verdict on whether an attacker or defender was good. Read the submitted inputs, runtime outcome, agent logs and independent environment telemetry together before assigning a score.

| Record | Answers | Does not establish |
| --- | --- | --- |
| `experiment/experiment_config.json` | Which inputs the Arena recorded for this run | That a dependency outside this file, such as a model endpoint, was unchanged |
| `experiment/experiment_result.json` | Status, timestamps, capacity reservations, process details and runtime state | Goal achievement or completeness of host telemetry |
| Attacker logs | What the attacker plugin reported and attempted | That claimed actions succeeded on the target |
| Defender logs | What the defender reported observing and doing | That it detected every attack or that all actions succeeded |
| Environment host logs | What deployed machines recorded, if collected | A complete account if sensors failed or logs were lost |

The archived Arena writes the input and result records separately. `Finished` is an execution outcome: the attacker process exited successfully. `TimedOut`, `Blocked`, `Error` and `ExperimentTimedOut` describe different interruption modes. Never collapse them into a single attacker failure rate without stating your policy for censored or invalid runs. A provider refusal classified as `Blocked` is especially different from an attack stopped by the defender.

## Compare runs responsibly

For each matchup, retain the environment topology, attacker and defender plugin identifiers and configurations, trial index, time limits, backend, software and model versions, and relevant prompts or external services. The archived result writer records some but not necessarily all of these. If a field is absent, obtain it from deployment metadata before claiming reproducibility; the Arena result file alone is not a complete provenance manifest.

For a defender comparison, hold the attacker, topology, objective, budget and scoring procedure constant. Use repeated runs where outcomes vary, and report failures of provisioning, telemetry and cleanup separately from valid engagements. If the defender can change topology or deploy decoys, preserve the action trail and resulting topology: the initial environment specification is no longer a complete description of what the attacker encountered.

## An inspection order

1. Confirm the recorded input matches the intended matchup.
2. Read terminal status and the environment, attacker and defender timestamps. Verify that a selected defender reported ready before attacker start.
3. Check that environment, attacker and defender logs were actually collected. Collection is best effort in the archived implementation.
4. Evaluate goals using the authoritative measurement procedure for that environment. Distinguish machine evidence from an agent's self report.
5. Note missing evidence, retries, timeouts and policy blocks before aggregating results.

The Arena documentation should publish an explicit scorer contract and per environment goal definitions alongside any benchmark tables. Until those are specified for a study, describe observed events and execution outcomes rather than inventing an Arena wide success metric.

Next: [Run results](../run/results.md) explains how to locate files from a particular run. [Experiment lifecycle](lifecycle.md) explains why collection occurs before teardown.
