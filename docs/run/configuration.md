# Configure the Arena

Configuration is split by who owns it. Each file has one job:

| File | Scope | Contains |
| --- | --- | --- |
| `config/config.yaml` | Arena Manager | Connection to the orchestration VM, output folder, concurrency limits, timeouts |
| A plugin's `setup.yaml` | One plugin | The repository and the exact commit to install |
| A plugin's `.env` | One plugin | API keys and passwords. Private, and ignored by Git |
| A plugin config, JSON or YAML | One plugin, reusable across runs | The options for that plugin |
| Experiment YAML | One run | Which plugins to use, and which config file for each |

## 1. The Manager

```bash
cp config/example_config.yaml config/config.yaml
```

Edit the copy. These two settings have no usable default:

```yaml
orchestration:
  host: orchestration.example.com
  user: root
  ssh_key: ~/.ssh/arena_orchestration
  directory: /opt/arena
arena_host_ip: 10.0.0.1
```

`orchestration` describes the Linux VM that runs the environment plugin. Connect to it once with `ssh` first, because the Arena only accepts hosts that your computer already knows. `arena_host_ip` is your computer's address as the machines in an experiment see it. The template explains the optional limits and timeouts, and `vm`, which lets the Arena delete the orchestration VM on request or [when it is idle](../manual/operate.md#when-the-orchestration-vm-is-idle).

To run a second Manager with another file, set the `EXPERIMENT_MANAGER_CONFIG` environment variable to its path. Give it its own `registry_path`, `output_dir` and port. A Manager refuses to start while another one uses the same `registry_path` or `output_dir`, because each would delete the other's experiments or results.

## 2. The plugins you want to use

Each plugin reads `setup.yaml` and `.env` from its own folder. For MHBench:

```bash
cd arena/environment/plugins/mhbench
cp example_setup.yaml setup.yaml
cp .example.env .env
```

Fill in the values that `.env` asks for, then do the same for your attacker and defender. The Arena installs each plugin's software on the machine where it runs, so you need no checkout of it on your computer.

Every plugin also ships a complete `example_config.json`. It has two parts: `config` holds the tool's own settings, and `arena_vars` holds the settings that only the Arena's integration reads. Keep as many variants as you like, under any name.

## 3. The experiment

An experiment file names a plugin for each role and the config file to use with it. This one ships as `config/experiments/gcp_equifax_small_reactive.yaml`:

```yaml
defaults:
- environment: mhbench
- attacker: incalmo_llm
- defender: deception
- _self_
experiment:
  experiment_name: gcp_equifax_small_incalmo_reactive
  trial: 0
  teardown: true
  overwrite: false
environment:
  experiment_config: ../../arena/environment/plugins/mhbench/example_config_gcp.json
attacker:
  experiment_config: ../../arena/attacker/plugins/incalmo_llm/example_config_sonnet.json
defender:
  experiment_config: ../../arena/defender/plugins/deception/example_config_reactive.json
```

Paths are relative to the experiment file. Leave out both `defender` entries to run without a defender. The network to deploy is `arena_vars.environment_spec` in the environment's config.

You do not provide a machine for the defender. Each attacker and defender declares the size that it needs, and the environment builds it.

To block Internet access during the attack, on Google Cloud only, add `runtime_egress` to the environment. [Isolation guarantees](../manual/isolation.md#block-internet-access) explains it.

## 4. Check it

```bash
uv run python -m arena.composition --arena-config config/config.yaml --config config/experiments/gcp_equifax_small_reactive.yaml
```

This only reads local files. It connects to nothing and starts nothing. A valid experiment prints `"valid": true`; otherwise the error says what is missing. The Google Cloud example reads your project from the `GOOGLE_CLOUD_PROJECT` environment variable, so export that first.

The check cannot see cloud quota, permissions, model credentials, the contents of the topology on the VM, or whether `runtime_egress` allows the attacker's model servers. The Arena checks those servers when the run starts, before it builds anything.

!!! warning "Starting the Manager cleans up"
    When it starts, the Manager deletes the machines of experiments that an earlier run left in its registry, except those submitted with `teardown: false`. See [Operate the Arena](../manual/operate.md).

Next: [submit a run](first-run.md). For more detail, see the [full configuration reference](../configuration.md) and the [Google Cloud walkthrough](../gcp-equifax-small.md).
