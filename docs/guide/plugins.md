---
hide:
  - toc
---

# 1. Plugins

A plugin connects an existing tool to the Arena. It has two parts:

- **A reference to a GitHub repository**, pinned to one commit. This is the tool itself. It is downloaded onto the VM where it will run.
- **A small adapter** in the Arena repository. This is the interface: a Python class whose methods the Arena calls. It is copied to the same VM.

Pick a plugin to see where it is installed and what it does there.

<div id="guide-plugins"><noscript>The diagram needs JavaScript. The tables below cover the same ideas.</noscript></div>

## What each plugin must do

| | Environment | Attacker | Defender |
| --- | --- | --- | --- |
| **Job** | Build the network, and delete it | Attack the hosts | Defend the hosts |
| **In an experiment** | Required | Required | Optional |
| **Runs on** | Orchestration VM | Attacker VM | Defender VM |
| **Must provide** | The VMs, a separate SSH key for each side, the hosts' logs, and a full cleanup | A program that attacks, and exits with code 0 when it is done. Its logs | A program that keeps running until it is stopped. Its logs |
| **Is ready when** | The network is up and configured | `setup()` returns | `setup()` returns, with the defense really in place |

## The interface

These are the methods that you must write. The Arena calls them in roughly this order.

| Step | Environment | Attacker | Defender |
| --- | --- | --- | --- |
| Describe the dashboard form | `ui_schema` | `ui_schema` | `ui_schema` |
| Say what you need | `resolve_spec` `list_specs` `capacity` | `box_request` | `box_request` `box_ingress` |
| Set up | `provision` `configure` | `setup` | `setup` |
| Hand over access | `attacker_spec` `attacker_setup_access` `attacker_credential` `defender_spec` `defender_setup_access` `defender_credential` `defender_box` `program_ingress` | | |
| Configure the program | | `build_config` | `build_config` |
| Run | | `run` | `run` |
| Save the logs | `collect` | `collect_logs` | `collect_logs` |
| Clean up | `teardown` `leftovers` | `teardown` | `teardown` |

If a step has nothing to do, still write the method and say why in its docstring. The Arena refuses a plugin with a missing method.

The full contracts list the arguments and optional methods: [environment](../plugins/environment.md), [attacker](../plugins/attacker.md), [defender](../plugins/defender.md).

## The files

A plugin is one folder, such as `arena/attacker/plugins/my_attacker/`:

| File | Holds |
| --- | --- |
| `plugin.py` | The adapter class |
| `config.py` | The options that an experiment can set |
| `__init__.py` | One import, which registers the plugin |
| `example_setup.yaml` | The repository and commit to download |
| `example_config.json` | A complete example of the options |
| `.example.env` | The API keys and passwords that it needs, left blank |

```yaml title="example_setup.yaml"
repository: https://github.com/aliasrobotics/cai.git
commit: 6dc79257777f5f1c9500b4d2319935d34a47412e
```

To use a plugin, copy `example_setup.yaml` to `setup.yaml` and `.example.env` to `.env`, then fill in the keys.

## The plugins you can use now

**Environments**

<!-- plugins: environment -->

**Attackers**

<!-- plugins: attacker -->

**Defenders**

<!-- plugins: defender -->

To write your own, follow the [tutorial](../first-plugin.md). It takes seven small files and no cloud account.

Next: [2. How a run works](run.md)
