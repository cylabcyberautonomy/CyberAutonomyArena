# Trace a diagnostic defender

This walkthrough uses the shipped `canary` defender to teach the interface without requiring cloud credentials. You will inspect its registration, its setup-to-start handoff, and the checks that you can run on your computer. At the end you should be able to explain where a new defender's behavior belongs and how to check its contract before a live run.

If you would rather write a plugin than read one, follow the [tutorial on the current site](https://cylabcyberautonomy.github.io/CyberAutonomyArena/first-plugin/).

## 1. Find the plugin and its base

Open [`arena/defender/plugins/canary/plugin.py`](../../arena/defender/plugins/canary/plugin.py) and [`arena/defender/plugins/base.py`](../../arena/defender/plugins/base.py). The canary class declares `config_type="canary"` and `type: Literal["canary"]`. The registration string is the name that an experiment selects. Its options come from `RunConfig` in the `config.py` beside it.

`arena/defender/plugins/__init__.py` imports every package in the folder, and each package's `__init__.py` imports its class. There is no separate list to edit.

## 2. See what it asks for

Two methods run before anything is installed:

- `box_request()` asks for a defender box with 2 vCPUs, 8 GB of memory and 20 GB of disk.
- `box_ingress()` asks for telemetry on port 9200, but only when the selected checks need it. Otherwise it returns `{}`.

Both are required of every defender.

## 3. Follow the two moments that matter

In `setup()`, the canary copies its runner to the defender box, launches it, and polls until the runner writes its readiness marker. If the runner exits or takes too long, `setup()` raises an error and the attack never starts.

In `start()`, it hands back the process that `setup()` launched. It does not launch a second one, because that one would not be armed.

`build_config()` returns the settings that the runner needs. `REQUIRED_CONFIG_KEYS` names three of them: `experiment_name`, `checks` and `fail_closed`. The Arena checks that they are present.

By default the canary reports failed checks and arms anyway. Set `fail_closed` to make a failed check stop the experiment.

## 4. See how it ends

`collect_logs()` copies the runner's log folder off the box and raises an error if it cannot. `teardown()` has nothing to release, and its docstring says so. Both are required even when there is nothing to do, so that a skipped step is always a decision.

## 5. Run the checks

```bash
uv sync --locked --extra mcp
uv run --no-sync python -m unittest discover -s scripts/tests
```

Success means that the plugins satisfy the offline contract. It does **not** establish that the canary can reach a live defender box or receive telemetry. For that, run it in a live environment and read its logs.

## 6. Apply the pattern to your defender

Copy the structure, not the canary's behavior:

1. Create the [files that every plugin needs](index.md#what-a-plugin-package-contains), with a unique `config_type`.
2. Write every method that the [defender contract](defender.md#methods) marks as required.
3. Add the plugin to `scripts/tests/fixtures/upstream/sources.json`, which records where each plugin's code comes from.
4. Run the full test suite again, then [test the plugin](testing.md) on a live range.

The equivalent pages for the other types are [Attacker](attacker.md) and [Environment](environment.md).
