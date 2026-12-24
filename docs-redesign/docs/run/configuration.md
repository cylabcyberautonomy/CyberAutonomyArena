# Configure the Arena

The Arena has two inputs that are easy to confuse:

| Input | Scope | Contains |
| --- | --- | --- |
| `config/config.yaml` | Manager process | Backend connection, plugin checkout paths, output directory, concurrency limits, timeouts |
| Experiment specification | One run | Environment, attacker, optional defender, run name, and run options |

The Manager loads its configuration at startup. To create it from the repository template:

```bash
cp config/example_config.yaml config/config.yaml
```

Edit the copied file. This minimal excerpt illustrates the *shape* of the required fields; replace both paths/addresses with values for your deployment:

```yaml
plugins:
  mhbench:
    checkout: /path/to/MHBench
arena_host_ip: 10.0.0.1
```

`arena_host_ip` is the address of the Arena Manager host as visible from deployed machines. It is not an ephemeral experiment bastion. Each selected external plugin also needs its own checkout configuration; for example, an `incalmo_strategy` run needs `plugins.incalmo_strategy.checkout`. A defender using Perry may need `plugins.llm_soc.checkout`. The template documents the supported plugin keys and `env_backend` settings for OpenStack or GCP.

Before starting the Manager, check the selected backend's credentials and quota; verify that the environment specification exists in the configured MHBench checkout; and verify that each selected plugin's external checkout and interpreter are installed. For a defender run, the environment must provide a defender box. The saved repository snapshot specifically requires the MHBench provisioning support described in its template.

> Starting the Manager invokes startup cleanup of leftover deployment resources in its configured backend. Check `config/config.yaml` and the backend account before starting it, especially on a shared cloud project.

For a second Manager with a different configuration file, the snapshot supports `EXPERIMENT_MANAGER_CONFIG` as an override. The [first run](first-run.md) uses this Manager configuration and a separate JSON experiment specification.

<!-- Source: Nov 2026 repository snapshot, arena/config.py, config/example_config.yaml, arena/experiment/manager.py. Verify with current version. -->
