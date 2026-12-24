# Run an experiment

An experiment run combines an environment plugin, an attacker plugin, and optionally a defender. The Arena Manager accepts an experiment specification, queues the run, invokes the plugins on the orchestration VM, and records status and output. [See the System map](../understand/system-map.md) for the machines and access boundaries.

Choose your route:

| I want to… | Start here |
| --- | --- |
| Check the repository without provisioning machines | [Run local checks](local-checks.md) |
| Prepare a deployment | [Configure the Arena](configuration.md) |
| Submit one real run | [Submit and monitor a run](first-run.md) |
| Follow runs in a browser | [Use the dashboard](dashboard.md) |
| Understand what happened | [Inspect evidence and results](results.md) |
| Investigate a failed run | [Troubleshoot](troubleshooting.md) |

**A live run provisions machines and may incur cloud and model charges.** Local checks exercise code without building an environment. The commands in this section were verified against the saved November 2026 repository snapshot; check them against the current checkout before using them on a live deployment.
