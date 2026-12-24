# Defender plugin contract

A defender plugin arms its detection or response system, generates its runner configuration, starts a reactive loop, and stops it at the end of the experiment run. `READY` means `setup()` finished arming the defender; merely launching an installer is insufficient.

Subclass `arena.defender.plugins.base.DefenderPlugin` with `config_type` and a matching `type: Literal[...]` discriminator. It shares the attacker lifecycle shape but has two important additions: `box_ingress()` and environment action requests.

| Method | Requirement | Purpose |
| --- | --- | --- |
| `ui_schema()` | Implement | Define dashboard fields and the same `config_type` as registration. |
| `build_config(experiment_name, env_spec, prepared)` | Implement | Produce JSON serializable runner settings, excluding SSH and management credentials. |
| `run(config_path, experiment_name, cfg)` | Implement unless overriding `start()` | Launch the reactive process and return it. |
| `setup(experiment, cfg, bastion_ip, access)` | Override when arming is needed | Set up telemetry, services, and required host access; return `PreparedDefender`. |
| `start(prepared, config_path, experiment_name, cfg, access)` | Optional | Launch the reactive process; default calls `run()`. |
| `box_ingress()` | Optional | Declare only necessary defender box ports, as `{"telemetry": [9200]}` or `{"forward": [...]}`. `{}` requests none. |
| `stop()`, `collect_logs()`, `teardown()` | Override when needed | Stop processes, copy evidence, release host side resources. |

The Arena's `run_setup()` wrapper calls `setup()`, writes `build_config()`, then injects the defender environment specification and scoped setup access into the runner configuration. Its `run_start()` wrapper emits `RUNNING` after `start()` returns. Do not override these wrappers.

`DefenderSetupAccess` can include victims and the defender box. **The first access record is a victim, not necessarily the defender box.** Select the defender box by matching its IP from `DefenderEnvSpec.box`. This matters for a box resident defender: `primary_access()` does not mean “box.”

If the defender restores, removes, or adds hosts, route those requests through the environment action channel. The environment plugin may reject unsupported actions. Declare the action channel through `uses_env_actions` where appropriate and test behavior against an environment that supports it. A defender must remain intelligible when an environment does not implement that optional capability.

Keep the runner's required fields in `REQUIRED_CONFIG_KEYS`. Test the plugin's readiness, ingress, and log collection in a live experiment after [offline conformance](testing.md).
