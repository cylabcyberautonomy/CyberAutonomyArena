# Run local checks

Use the repository's code checks before configuring a cloud backend or building a plugin. They exercise the implementation; they do not create a victim network, execute an attacker, or validate cloud credentials.

From the Arena repository root, install the project and development dependencies, then run the tests:

```bash
uv sync --group dev
uv run python -m pytest scripts/tests/
```

If you only need the project structure and experiment timeout checks, the repository also provides these standard library test commands:

```bash
uv run python -m unittest discover -s scripts/tests -p test_project_structure.py -v
uv run python -m unittest discover -s scripts/tests -p test_experiment_timeout.py -v
```

A successful local check exits with status zero. Failures here are code or dependency failures; they are not evidence about whether a particular attacker or defender works on a deployed range.

Next, [configure the Arena](configuration.md) if you have a supported cloud backend and access to the required external plugin checkouts.

<!-- Source: Nov 2026 repository snapshot, docs/configuration.md and scripts/tests/. Confirm against current checkout. -->
