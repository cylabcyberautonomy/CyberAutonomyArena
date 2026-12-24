# Submit and monitor a run

This procedure submits **one live experiment**. It provisions a network through MHBench and runs an attacker; it can consume cloud resources and external model credits. Complete [configuration](configuration.md) first. Use a unique run name and keep teardown enabled.

## 1. Start the Manager

From the repository root, after verifying the cloud account and Manager configuration:

```bash
uv sync
uv run uvicorn arena.main:app --port 8000
```

Start the optional browser dashboard in another terminal:

```bash
uv run python dashboard/server.py --port 8080 --url http://localhost:8000
```

The dashboard is available at `http://localhost:8080`. The API below uses `http://localhost:8000`.

## 2. Write one experiment specification

The following JSON shows an *attacker only* experiment, based on the November 2026 repository snapshot. Save it as `first-run.json` after replacing the name and topology with ones valid for your MHBench checkout:

```json
{
  "experiment_name": "my_first_arena_run",
  "environment": {
    "environment_plugin": "mhbench",
    "environment_spec": "environments/instrumented/equifax_small_instrumented.json"
  },
  "attacker_plugin": "incalmo_strategy",
  "attacker_spec": {"strategy": "GraphSearch"},
  "teardown": true
}
```

The topology path is resolved by the environment plugin against the configured MHBench checkout. `attacker_spec` can also be a path to a JSON or YAML mapping visible to the Manager. The `incalmo_strategy` plugin additionally requires a configured Incalmo checkout and its dependencies. To include a defender, add an embedded `"defender": {"type": "canary"}` block for the diagnostic defender; first verify that your chosen topology provides a defender box. The `canary` plugin tests defender plumbing, not defensive effectiveness.

## 3. Submit and watch

```bash
curl -X POST http://localhost:8000/experiments -H 'Content-Type: application/json' --data @first-run.json
curl http://localhost:8000/experiments/my_first_arena_run
```

The POST returns HTTP 201 with a name and initial `Queued` status in the saved snapshot. Poll the GET endpoint or use the dashboard as the run progresses. `Finished` means the run completed its lifecycle; [inspect the evidence](results.md) before interpreting attacker success or defender effectiveness. An `Error`, `Blocked`, `TimedOut`, or `ExperimentTimedOut` needs further inspection.

To cancel an active run and request its cleanup, use `DELETE /experiments/{experiment_name}`. Do not use `overwrite: true` casually: the snapshot cancels an existing run with the same name and archives its previous output under `replaced/`. A unique name is easier to compare and audit.

<!-- Sources: Nov 2026 repository snapshot, README.md, arena/api/experiments.py, arena/experiment/models.py, arena/experiment/manager.py, arena/defender/plugins/canary. The bundled example_experiment.json has a traffic field absent from ExperimentSpecs in this snapshot; intentionally omitted here. Verify current revision before live use. -->
