# Use the dashboard

The dashboard gives you a live view of registered runs, a form for constructing experiments, and access to the files that a run produces. Start it alongside the Arena Manager as shown in [Submit and monitor a run](first-run.md).

## Open it from another computer

The dashboard has no login, and it submits with the `gcloud` login of the person who started it. It therefore accepts connections only from the computer that it runs on. To open your dashboard from another computer, run an SSH tunnel on that computer:

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<dashboard computer>
```

Then open `http://localhost:8080` there.

`--host <address>` makes the dashboard listen on another address, and it prints a warning when that address is not local. **Anyone who can reach it can then submit experiments as you, which costs cloud money, delete running experiments, and read their files.** Use it only on a network where you trust everyone.

The dashboard refuses a submission, a priority change or a deletion with HTTP 403 when the request comes from another website, or when you opened the page with a name that the dashboard does not know. It accepts `localhost` and, with a `--host` that is not local, an IP address or the name that you gave to `--host`. The error says which address to open. A script must use the [Manager's API](../reference/index.md) or the [MCP server](../mcp.md) instead.

## Is my run progressing?

Open the **Experiments** tab and find the run by name. The list refreshes every five seconds, and the status shows the current lifecycle stage. Open the run's files and read `experiment/experiment.log` when a status stalls or an error appears. A missing file may mean that the run has not reached collection, or that the plugin does not write that file.

The dashboard does not show why the Arena refused to certify a run. Read `certified` and `violations` from `GET /experiments/{experiment_name}` or `experiment_result.json`; [Inspect evidence and results](results.md) explains them.

## What exactly will the Submit form run?

The **Submit** tab lists the topologies that the environment plugin offers and builds the attacker and defender fields from each plugin's form definition. Add at least one attacker, and add **No defender** to run without one. The form submits every combination:

`attackers × defenders × environments × repeats`

It shows the total before you submit. The dashboard submits with the `gcloud` login of the person who started it, so each person should run their own. Each combination is a separate run; several attackers are never combined into one.

Use a diagnostic defender such as `canary` to check the defender connection. Use a real defender to study its behavior; a successful canary run does not measure detection or response quality.

## What happened after the run?

Open the run's output files. Read the Manager log and runtime record first, then the attacker, defender, and environment evidence. [Interpret the evidence](results.md) before calling an attack successful or a defense effective.

## Viewing a run's trajectory

After a run finishes, you can inspect its trajectory — agent actions, timeline, and cost — in the
[cyber-trajectory-viz](https://github.com/cylabcyberautonomy/cyber-trajectory-viz) dashboard. Point it
at the arena's `output/` folder (`./serve.sh --runs <output>`) and open http://127.0.0.1:8090.
