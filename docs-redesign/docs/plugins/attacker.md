# Attacker plugin contract

An attacker plugin prepares an attacker foothold, generates the agent's run configuration, and starts the attacking process. Its `setup()` must finish before the Arena marks the attacker ready. The Arena starts the attacker after the defender has been armed, when one is selected.

The base is `arena.attacker.plugins.base.AttackerPlugin`. Subclass it with `config_type="your_name"` and a matching Pydantic discriminator, `type: Literal["your_name"]`.

| Method | Requirement | Purpose |
| --- | --- | --- |
| `ui_schema()` | Implement | Describe editable fields to the dashboard; `config_type` must match the registry name. |
| `build_config(experiment_name, env_spec, prepared)` | Implement | Produce a JSON serializable dictionary for your runner. Use the agent facing `AttackerEnvSpec`. |
| `run(prepared, config_path, experiment_name, cfg)` | Implement unless overriding `start()` | Launch the process and return an `asyncio.subprocess.Process`. |
| `setup(experiment, cfg, bastion_ip, access)` | Override when preparation is needed | Install or configure dependencies on the foothold; return a `PreparedAttacker` baton. |
| `start(prepared, config_path, experiment_name, cfg, access)` | Optional | Launch with access established at setup. Default calls `run()`. |
| `stop(experiment, cfg, access)` | Override for remote work | Stop local and remote processes. |
| `collect_logs(experiment, cfg, dest, access)` | Override for remote logs | Bring attacker evidence into the requested destination. |
| `teardown(experiment_name, cfg)` | Override if needed | Release host side resources; safe when nothing was created. |

Implement the unprefixed methods. The Arena calls the base's `run_setup()`, `run_start()`, and `run_stop()` wrappers; do not override them. The setup wrapper persists access, invokes `setup()`, writes and validates `build_config()`, and emits `READY` only after success.

`setup()` receives a list of scoped `AttackerSetupAccess` records. `primary_access(access)` selects the first foothold. Never load a broad environment management credential. Keep SSH keys and bastion routing out of `build_config()`; the setup and start methods receive access for that purpose. Declare keys the runner needs in `REQUIRED_CONFIG_KEYS` to make missing configuration a validation failure.

An attacker can use an external project or a runner in the same package. Keep installation and remote launch logic in the plugin; keep the attacker's decision process in its runner. The [testing guide](testing.md) distinguishes the cloud free contract test from a live foothold test.
