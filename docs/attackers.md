# Attackers

An attacker runs an offensive agent from one machine inside the network, the foothold. If you have not written a plugin
before, start with [your first plugin](first-plugin.md).

## What you get

- **The run specification**, `env_spec` in `build_config()`. It holds the objective and the foothold's name and address,
  and no keys. It does not describe the rest of the network, because finding that out is the attacker's job.
- **Access**, `access` in `setup()`, `start()`, `stop()` and `collect_logs()`. It holds a key that opens the foothold
  and nothing else.

`setup()` receives a list of access entries, and the other methods receive the first one directly. To run a command on
the foothold:

```python
command = self.primary_access(access).ssh_base()   # in setup()
command = access.ssh_base()                        # in start(), stop() and collect_logs()
```

Both give the start of an `ssh` command as a list. Add the remote command to the end.

## Your machine

`box_request()` is required. It states the vCPUs and memory that your tool needs, and the environment builds a foothold of
at least that size:

```python
def box_request(self, cfg=None):
    return AttackerBoxRequest(vcpus=8, ram_gb=32)
```

Import it with `from ...env_spec import AttackerBoxRequest`. Add `disk_gb` only if you need more disk than the attacker's
image has. A deployment fails when `disk_gb` is smaller than the image. The arena refuses an attacker without this method
as soon as an experiment selects it, and stops before it builds a machine if the method returns anything else.

## Your AI model

`model_urls(environment)` returns the URLs of the model servers your attacker calls, or `[]` if it uses no model.
`environment` holds the variables from your `.env`. The arena asks only when an experiment
[cuts off Internet access](runtime-egress.md) during the attack. It then refuses the run before building anything if
those servers are not allowed, or if the method is missing. `arena/attacker/model_access.py` has the addresses of the
common providers.

## When each method is called

1. `setup()` installs what you need and waits until it works.
2. `build_config()` returns the settings for your program.
3. The defender, if there is one, is set up while you wait.
4. `start()` calls `run()`, which starts your program and returns at once.
5. `stop()` is called when the time limit is reached.
6. `collect_logs()` copies your logs off the foothold.
7. `teardown()` releases anything that outlives the foothold.

## Methods you can write

This table comes from [`arena/attacker/plugins/base.py`](../arena/attacker/plugins/base.py).

<!-- methods: attacker -->

Do not write any method whose name starts with `run_`. The arena uses those to call yours.

## Using a command-and-control server

Start the server in `setup()`, then wait there until an agent has connected. There is no shared class for this. Copy the
structure of [`incalmo_strategy`](../arena/attacker/plugins/incalmo_strategy), which has methods to start the server, wait
for it, wait for the first agent and stop it. If the server is a Docker container, set `requires_docker = True`.

## Plugins to learn from

- [`scripted_chain`](../arena/attacker/plugins/scripted_chain): the smallest attacker, with no LLM
- [`terminus`](../arena/attacker/plugins/terminus): an LLM that types into a shell on the foothold
- [`incalmo_llm`](../arena/attacker/plugins/incalmo_llm): an LLM that plans attacks through a command-and-control server
