# Run local checks

Run the repository's checks before you configure a cloud backend or build a plugin. They need no cloud account, no virtual machine and no LLM key. They do not create a network, run an attack or test cloud credentials.

You need Git, Python 3.11 or later, and [uv](https://docs.astral.sh/uv/). From the Arena repository root, install the locked dependencies and run the same checks as CI:

```bash
uv sync --locked --extra mcp
uv run --no-sync python -m arena.plugin_experiments
uv run --no-sync python -m unittest discover -s scripts/tests
```

The second command checks the configuration files in the plugin folders. The third runs the test suite.

To check only the source conventions for plugins, you do not need to install anything:

```bash
python3 -m unittest discover -s scripts/tests -p 'test_plugin_*.py'
```

A successful check exits with status zero. Failures here are code or dependency failures; they are not evidence about whether a particular attacker or defender works on a deployed range.

Next, [configure the Arena](configuration.md) if you have a Google Cloud or OpenStack account that MHBench can deploy to.
