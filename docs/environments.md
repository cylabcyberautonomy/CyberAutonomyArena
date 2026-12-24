# Environments

An environment plugin builds the network for one experiment, gives each side its access, and deletes everything
afterwards. This is the largest kind of plugin. You only need one to support another cloud or another way of building
networks. For a new network layout, add a topology to
[MHBench](https://github.com/cylabcyberautonomy/MHBench), which the existing plugin uses.

## What it has to guarantee

- **Two separate keys.** The attacker's key opens the foothold and nothing else. The defender's key opens the defender
  box and the hosts it protects. The management key never leaves the environment plugin.
  [Security model](security-model.md) explains why.
- **Two kinds of information.** Each side gets a run specification without keys, and separate access for setup.
- **An isolated defender box** of the size that the defender declares, and none without a defender. It is a machine that the attacker can neither reach nor find in its specification.
- **Complete cleanup.** `teardown()` removes everything created for the experiment, including hosts that a defender
  added during the attack, and also after a deployment that failed halfway.
- **Progress reports.** `provision()`, `configure()` and `teardown()` each report their start and end on `lc`.

## Methods you can write

This table comes from [`arena/environment/plugins/base.py`](../arena/environment/plugins/base.py). All of these methods
run on the orchestration VM.

<!-- methods: environment -->

## Plugin to learn from

[`mhbench`](../arena/environment/plugins/mhbench) is the only environment so far. `plugin.py` connects the arena's
methods to the modules that do the work, such as `deployer.py` and `teardown.py`.
