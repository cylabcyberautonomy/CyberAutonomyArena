# Trace a diagnostic defender

This walkthrough uses the shipped `canary` defender to teach the interface without requiring cloud credentials. You will inspect its registration, its setup to start handoff, and the checks that can be run on your workstation. At the end you should be able to explain where a new defender's behavior belongs and how to check its contract before a live run.

## 1. Find the plugin and its base

From the repository root, open `arena/defender/plugins/canary/plugin.py` and `arena/defender/plugins/base.py`. The canary class declares `config_type="canary"` and `type: Literal["canary"]`. The registration string is the value selected in the experiment specification; the type discriminator is Pydantic's check on the selected plugin's fields.

The package is discovered through `arena/defender/plugins/__init__.py`, which imports its child packages. When adding your own plugin, create `arena/defender/plugins/<name>/plugin.py` and export the class from that package's `__init__.py`. No separate global registration list is required in the inspected snapshot.

## 2. Follow the two moments that matter

In `setup()`, the canary prepares and launches a runner on the defender box and waits for readiness. In `start()`, it hands back the process already launched at setup, or launches one if necessary. That distinction matters: an experiment should not begin the attacker while the defense is still installing.

In `build_config()`, the plugin produces settings that the runner needs. It declares `REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "checks", "fail_closed"})`. The base wrapper validates these keys and writes a runner config. `box_ingress()` declares a telemetry port only when the selected checks need it.

## 3. Run the contract checks

In the environment used to develop the repository, install its documented development dependencies, then run:

```sh
pytest -q scripts/tests/
```

Success means that the registered plugins satisfy the inspected offline contracts: discovery, lifecycle method shape, UI schema, runner config fields, and credential boundaries checked by these tests. It does **not** establish that the canary can reach a live defender box or receive telemetry. For that, use a live environment and inspect its canary check results and logs.

## 4. Apply the pattern to your defender

Copy the structure, not the canary's behavior. Define a unique registration name and `type` value; declare only the fields your runner needs; implement `ui_schema()`, `build_config()`, and `run()` or `start()`. Implement `setup()` when the defense needs to arm a sensor or deploy to the defender box. Override `collect_logs()` for logs that live elsewhere. Ask for only the ingress your runner requires.

The inspected `test_plugin_conformance.py` has an explicit table of required config keys for shipped attacker and defender plugins. A newly added plugin needs a corresponding entry there as well as its class declaration. Run the full repository test suite after extending it:

```sh
pytest scripts/tests/
```

For exact argument and return contracts, continue to the [Defender contract](defender.md). The equivalent paths for other plugin types are [Attacker](attacker.md) and [Environment](environment.md).

