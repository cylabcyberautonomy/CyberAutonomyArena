# Available plugins

Select an environment and an attacker for each experiment run; a defender is optional. These tables are generated from the plugins in the repository. Being listed does not mean that every combination has been tested on every cloud.

## Environments

<!-- plugins: environment -->

## Attackers

<!-- plugins: attacker -->

## Defenders

<!-- plugins: defender -->

## Which to choose

- **To check that everything is connected,** pair `scripted_chain` with `chain_monitor`. Neither uses an LLM. Use `canary` to check a defender's access and telemetry.
- **For research,** record the exact attacker, defender, environment and settings of every run.

The [run guide](../run/index.md) explains how to configure a pairing; the [plugin contracts](index.md) explain how to add another implementation.
