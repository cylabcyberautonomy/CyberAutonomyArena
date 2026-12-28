# Defender plugin contract

A defender plugin arms its detection or response system, generates its runner configuration, starts a reactive loop, and stops it when the attack is over. It runs on the defender box, a machine of its own that the attacker is not told about.

The base class is `DefenderPlugin`, in [`arena/defender/plugins/base.py`](../../arena/defender/plugins/base.py). Subclass it with `config_type` and a matching `type: Literal[...]`. It has the same shape as an [attacker](attacker.md), with the differences below.

## Methods

This table is generated from the base class.

<!-- methods: defender -->

The Arena calls these through its own `run_setup()`, `run_start()` and similar wrappers. Do not override the wrappers. Unlike an attacker's, `run()` takes three arguments: `config_path`, `experiment_name` and `cfg`.

## `setup()` arms the defender

`setup()` must arm the defender completely, wait until it works, and raise an error if it does not. Launching an installer and returning is not enough: the Arena treats the return of `setup()` as *ready*. The attack starts only after that, once your program is also running.

Your program must then keep running until the attack is over. If it ends early, the Arena stops the attack and fails the attempt.

## Size of the box

```python
def box_request(self, cfg=None):
    return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)
```

Import it with `from ...env_spec import DefenderBoxRequest`. All three values are required, and the environment builds the box to match.

## Ports

No port on the box is open unless `box_ingress()` asks for it. Return `{}` for none.

```python
def box_ingress(self):
    return {"telemetry": [9200]}
```

`telemetry` sends the logs that the hosts produce to that port on your box. `forward` passes connections from the hosts through to it.

## Access

Your key opens the defender box and the hosts that you protect, and `env_spec` lists those hosts and their subnets.

!!! warning "The first access record is not your box"
    The list starts with the hosts and ends with the defender box. Find the box by looking for the record whose `host` equals `env_spec.box.ip`. `primary_access()` returns a host.

After `build_config()`, the Arena adds `defender_setup_access`, `defender_env_spec` and `log_dir` to your program's settings. Do not return keys from `build_config()` yourself.

## Changing the network during the attack

Set `uses_env_actions = True` on the class to ask the environment to add, remove or rebuild a host. The Arena refuses the pairing before either side is set up if the environment does not support such requests. They are defined in [`env_requests.py`](../../arena/environment/env_requests.py).

## Plugins to learn from

- [`chain_monitor`](../../arena/defender/plugins/chain_monitor): the smallest defender
- [`canary`](../../arena/defender/plugins/canary): checks the connection and telemetry; [traced step by step](first-plugin.md)
- [`velociraptor`](../../arena/defender/plugins/velociraptor): installs a server and waits until it is armed
- [`llm_soc`](../../arena/defender/plugins/llm_soc): receives telemetry and lets LLM agents respond
