# Submit and monitor a run

This procedure submits **one live experiment**. It provisions a network through MHBench and runs an attacker; it can consume cloud resources and external model credits. Complete [configuration](configuration.md) first. Use a unique run name and keep teardown enabled.

## 1. Start the Manager

From the repository root:

```bash
uv sync --locked --extra mcp
uv run uvicorn arena.main:app --host 127.0.0.1 --port 8000
```

Leave it running until your experiments have ended. Stopping it cancels the experiments that are still in progress.

Start the optional browser dashboard in another terminal:

```bash
uv run python dashboard/server.py --port 8080 --url http://localhost:8000
```

The dashboard is at `http://localhost:8080`, on this computer only. From another computer, [use an SSH tunnel](dashboard.md#open-it-from-another-computer). The Manager's API is at `http://localhost:8000`.

## 2. Check the experiment

Use the experiment file from [Configure the Arena](configuration.md#3-the-experiment). Ask the Manager to check it without queueing anything:

```bash
curl -X POST http://localhost:8000/experiments/validate -H 'Content-Type: application/json' -d '{"config": "config/experiments/gcp_equifax_small_reactive.yaml"}'
```

The path refers to a file on the computer that runs the Manager. To change a value for one run, add `overrides`:

```json
{
  "config": "config/experiments/gcp_equifax_small_reactive.yaml",
  "overrides": ["experiment.experiment_name=my_first_arena_run"]
}
```

## 3. Submit and watch

The Arena records who submits each experiment, and refuses a submission without a personal `gcloud` login. Log in once on the computer that you submit from:

```bash
gcloud auth login
```

Then submit with one of these. Both send your login for you:

- **The [MCP server](../mcp.md)** submits experiment files. Ask your assistant to call `arena_submit_files` with:

    ```json
    {
      "experiments": [
        {"config": "config/experiments/gcp_equifax_small_reactive.yaml",
         "overrides": ["experiment.experiment_name=my_first_arena_run"]}
      ]
    }
    ```

- **The [dashboard](dashboard.md)** builds experiments from a form instead of a file, and chooses their names.

Submitting starts the experiment and creates machines that cost money. The status is `Queued` at first. The Arena keeps a private copy of the configuration, so editing the files afterwards does not change this run. Follow it with:

```bash
curl http://localhost:8000/experiments/my_first_arena_run
```

`Finished` means that the attacker's program ended normally and that the run passed the Arena's validity checks. It does not mean that the attack succeeded. [Inspect the evidence](results.md) before you interpret it.

## Cancel a run

```bash
curl -X DELETE http://localhost:8000/experiments/my_first_arena_run
```

This stops the run, collects what logs it can, deletes its machines and removes it from the registry. HTTP 503 means that cleanup is incomplete: read the experiment's `error` and send the request again.

Do not use `overwrite: true` casually. It cancels an existing run with the same name and moves its output to `replaced/`.

## Several experiments

- `arena_submit_files` takes several experiment files at once. If one is invalid, none is queued.
- The MCP server and the dashboard can both submit every combination of the plugins that you choose.
- [Who is submitting](../configuration.md#who-is-submitting) explains what the Arena keeps from your login, and how to reach a Manager on another computer.
