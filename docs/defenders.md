# Defenders

A defender detects, deceives or responds to the attacker. It runs on a machine of its own, the defender box, which the
attacker does not know about. The files and the class look the same as for an attacker, so start with
[your first plugin](first-plugin.md) and put the folder in `arena/defender/plugins/`.

## What is different from an attacker

- **`setup()` arms the defender.** It must arm the defender completely, wait until it works, and raise an error if it does not.
  The arena starts the attack once `setup()` has returned and your program is running.
- **You declare your machine.** `box_request()` is required. It states the vCPUs, memory and disk that your tool needs,
  and the environment builds a defender box of that size:

    ```python
    def box_request(self, cfg=None):
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)
    ```

    Import it with `from ...env_spec import DefenderBoxRequest`. The arena refuses a defender without this method as soon
    as an experiment selects it, and stops before it builds a machine if the method returns anything else.

- **You can see the network.** `env_spec` lists its hosts and subnets.
- **Your key opens more.** It works on the defender box and on the hosts that you protect.
- **`run()` takes three arguments**, `config_path`, `experiment_name` and `cfg`. There is no `prepared`.

!!! warning "The first access entry is not your box"
    The access list starts with the hosts and ends with the defender box. To find the box, look for the entry whose
    `host` equals `env_spec.box.ip`. `primary_access()` returns a host.

## Methods you can write

This table comes from [`arena/defender/plugins/base.py`](../arena/defender/plugins/base.py).

<!-- methods: defender -->

The arena adds the access list, the network description and the log folder to your program's settings after
`build_config()`. Read them there as `defender_setup_access`, `defender_env_spec` and `log_dir`.

## Receiving logs from the network

No port on the defender box is open unless you ask for it. Ask with `box_ingress()`, which is required. Return `{}` for
no ports.

```python
def box_ingress(self):
    return {"telemetry": [9200]}
```

`telemetry` sends the logs that the hosts produce to that port on your box. `forward` passes connections from the hosts
through to it. The environment opens exactly these ports and no others.

## Changing the network during the attack

Set `uses_env_actions = True` on the class to ask the environment to add, remove or rebuild a host. Send requests to the
address and token that the arena provides. The environment decides whether it supports them, and the arena refuses the
experiment before the attack if it does not. The requests are defined in
[`env_requests.py`](../arena/environment/env_requests.py).

## Plugins to learn from

- [`chain_monitor`](../arena/defender/plugins/chain_monitor): the smallest defender, with a `setup()` that checks a host
- [`velociraptor`](../arena/defender/plugins/velociraptor): installs a server and waits until it is armed
- [`llm_soc`](../arena/defender/plugins/llm_soc): receives telemetry and lets LLM agents respond
