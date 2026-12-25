# Test a plugin

Plugin tests answer different questions. Passing the offline suite is the first gate; a live experiment is the evidence that deployment, access, readiness, action handling, and cleanup work on a real backend.

| Check | What it can establish | What it cannot establish |
| --- | --- | --- |
| `test_plugin_layout.py`, `test_setup_files.py` | The package has its files, and its examples are complete | That the upstream project installs on a VM |
| `test_lifecycle_hooks.py`, `test_lifecycle_enforcement.py` | Required methods exist, with the right arguments, and the Arena refuses plugins without them | That `setup()` really waits until the plugin is ready |
| `test_plugin_boundaries.py`, `test_plugin_cleanup_rules.py` | The plugin uses public interfaces and does not hide errors | That everything the plugin starts is also stopped |
| `test_plugin_review_rules.py` | Downloads are checked, and the plugin does not start its outcome at `True` or `False` | That a checksum came from the publisher |
| `test_model_access.py`, `test_runtime_egress.py` | An AI attacker names its model servers, and the planned firewall rules allow only what is listed | That a live range blocks the rest |
| `test_experiment_orchestration.py` | The Arena's own order of events, with fake plugins | Backend operation on live machines |
| One live experiment | Provisioning, running, observing, and collecting from a selected deployment | Reliability across every topology or cloud |

All of these files are in `scripts/tests/`. Run the same commands as CI from the repository root:

```bash
uv sync --locked --extra mcp
uv run --no-sync python -m arena.plugin_experiments
uv run --no-sync python -m unittest discover -s scripts/tests
```

[Testing Arena changes](../testing.md) describes every test file. The suite finds a new plugin by itself. Two things are yours to add:

- **An entry in `scripts/tests/fixtures/upstream/sources.json`**, which records where the plugin's code comes from. A test fails until it is there.
- **Tests for your plugin's own behavior**, in `scripts/tests/test_<plugin>.py`. Include one that makes installation or arming fail and checks that `setup()` raises an error.

Keep cloud, SSH and LLM calls out of this suite. `example_prepared()` lets the tests call `build_config()` without running `setup()`.

## The live check

Record the experiment and the plugin version. Then verify that:

1. `setup()` reports ready only after the real prerequisites are met.
2. The run ends with `certified: true`. Otherwise read [`violations`](../run/results.md).
3. The attacker, defender and host logs contain what you expect.
4. The cloud lists nothing left of the run, including hosts that a defender added.

Use a dedicated orchestration VM and [tear the Manager down](../operate/index.md#remove-everything) afterwards, even if the run failed. A single successful smoke run is an integration check, not a performance evaluation.
