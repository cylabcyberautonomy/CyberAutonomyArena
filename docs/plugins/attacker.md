# Attacker plugin contract

An attacker plugin prepares a foothold, generates the agent's run configuration, and starts the attacking process. The Arena copies the plugin to the foothold and calls its methods there.

The base class is `AttackerPlugin`, in [`arena/attacker/plugins/base.py`](../../arena/attacker/plugins/base.py). Subclass it with `config_type="your_name"` and a matching `type: Literal["your_name"]`.

## Order of calls

1. `box_request()` tells the environment how large the foothold must be.
2. `setup()` installs what you need and waits until it works. Returning means *ready*.
3. `build_config()` returns the settings for your program.
4. The defender, if there is one, is armed while the attacker waits.
5. `start()` calls `run()`, which launches your program and returns at once.
6. `stop()` is called if the time limit is reached.
7. `teardown()` releases what outlives your program, and `collect_logs()` copies your logs.

## Methods

This table is generated from the base class.

<!-- methods: attacker -->

The Arena calls these through its own `run_setup()`, `run_start()` and similar wrappers. Do not override the wrappers.

## Size of the foothold

```python
def box_request(self, cfg=None):
    return AttackerBoxRequest(vcpus=8, ram_gb=32)
```

Import it with `from ...env_spec import AttackerBoxRequest`. Add `disk_gb` only if you need more disk than the attacker's image has. A deployment fails when it is smaller than the image.

## Your AI model

`model_urls(environment)` returns the URLs of the model servers that your attacker calls during the attack, or `[]` if it uses no model. `environment` holds the variables from your `.env`.

```python
def model_urls(self, environment):
    return []
```

The Arena asks only when an experiment [cuts off Internet access](../understand/security.md#cutting-off-internet-access) during the attack. It then refuses the run before it builds anything if one of those servers is not allowed, or if the method is missing. [`model_access.py`](../../arena/attacker/model_access.py) has the addresses of the common providers.

## Access

`setup()` receives a list of `AttackerSetupAccess` records; `self.primary_access(access)` picks the foothold. The other methods receive that one record directly. Both have `ssh_base()`, which returns the start of an `ssh` command as a list.

Keep keys and routing out of `build_config()`. Its `env_spec` holds the objective and the foothold's identity, and does not describe the rest of the network, because discovering that is the attacker's job.

List the settings that your program cannot do without in `REQUIRED_CONFIG_KEYS`. The Arena then stops early, with a clear message, when one is missing.

## Using a command-and-control server

Start the server in `setup()` and wait there until an agent has connected. There is no shared class for this, so copy the structure of [`incalmo_strategy`](../../arena/attacker/plugins/incalmo_strategy). Set `requires_docker = True` if the server is a Docker container on the computer that runs the Manager.

## Exit codes

Exit code 0 means that your program ended normally. Any other code fails the attempt, which may be retried.

## Plugins to learn from

- [`scripted_chain`](../../arena/attacker/plugins/scripted_chain): the smallest attacker, with no LLM
- [`terminus`](../../arena/attacker/plugins/terminus): an LLM that types into a shell on the foothold
- [`incalmo_strategy`](../../arena/attacker/plugins/incalmo_strategy): starts a command-and-control server in `setup()` and waits there for the first agent
