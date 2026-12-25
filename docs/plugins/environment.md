# Environment plugin contract

An environment plugin makes an experiment's network real. It owns provisioning, configuring, scoped access for the two agents, evidence collection, and resource cleanup. It is responsible for every host it creates, including hosts added while the defender is running.

You need one only to support another cloud or another way of building networks. For a new network layout, add a topology to [MHBench](https://github.com/cylabcyberautonomy/MHBench), which the existing plugin uses.

The base class is `EnvironmentPlugin`, in [`arena/environment/plugins/base.py`](../../arena/environment/plugins/base.py). All of its methods run on the orchestration VM.

## What it has to guarantee

The Arena checks what it can: that sizes are reported, that the keys differ and reach only their own side's machines, that no specification leaks a key or the defender box, and that nothing is left after teardown. A broken check fails the attempt or leaves the run uncertified.

- **Real sizes.** `capacity()` reports the vCPUs, memory and disk of every machine before anything is created.
- **Two separate keys.** The attacker's key opens the foothold and nothing else. The defender's key opens the defender box and the hosts it protects. The management key never leaves the environment plugin.
- **No leaks in the specifications.** Neither side's specification contains a key, and the attacker's does not reveal the defender box.
- **All the evidence.** `collect()` copies every host's logs before teardown, and raises an error if any are missing.
- **Complete cleanup.** `teardown()` removes everything created for the run, including hosts added during the attack and the remains of a failed deployment. `leftovers()` then asks the cloud what still exists.
- **The machines that were asked for.** The foothold and the defender box have the size that each plugin requests with `box_request()`. Without a defender, no defender box is built.
- **Progress reports.** `provision()`, `configure()` and `teardown()` each report their start and end on `lc`.
- **Exact ingress.** `program_ingress()` opens the ports that the defender asked for and no others.

## Methods

This table is generated from the base class.

<!-- methods: environment -->

## Cutting off Internet access

`seal()` is optional. The Arena calls it after both sides are set up and just before the attack, so that an environment can restrict outbound traffic. An error stops the run before the attack starts.

An environment that implements `seal()` must also implement `attacker_destinations(cfg)`. It returns the outside addresses that the attacker may still reach, or `None` when the experiment asks for no restriction. The Arena compares them with the attacker's model servers before it builds anything.

## Judging the objective

`judge_objective()` is optional. The Arena calls it after `collect()` succeeded, so that an environment can decide from the collected files whether the attacker met its objective. It must name the files that show it. Return `None` when they do not settle the question; the result then says `unknown`. Never treat missing evidence as a failed attack. MHBench does not implement it yet.

## Changing the network during a run

`add_host()`, `remove_host()` and `rebuild_host()` are optional. To support them, implement them and return `True` from `supports_dynamic_topology()`. Record created hosts durably enough that `teardown()` finds them even after a partial failure. Never report success for an operation that you do not support.

## Plugin to learn from

[`mhbench`](../../arena/environment/plugins/mhbench) is the only environment so far. Its `plugin.py` connects the Arena's methods to the modules that do the work, such as `deployer.py`, `collect.py` and `teardown.py`.

Test provisioning, access, evidence collection and cleanup on the real backend as well. The [offline tests](testing.md) cannot establish them.
