# Run an experiment

An experiment run combines an environment plugin, an attacker plugin, and optionally a defender. The Arena Manager runs on your computer. It accepts an experiment, queues it, and drives the plugins over SSH: the environment plugin on the orchestration VM, the attacker on its foothold and the defender on its own box. [See the system map](../understand/architecture.md) for the machines and access boundaries.

Choose your route:

| I want to… | Start here |
| --- | --- |
| Check the repository without provisioning machines | [Run local checks](local-checks.md) |
| Prepare a deployment | [Configure the Arena](configuration.md) |
| Submit one real run | [Submit and monitor a run](first-run.md) |
| Submit and follow runs in a browser | [Use the dashboard](dashboard.md) |
| Let an AI assistant submit and follow runs | [Use the MCP server](../mcp.md) |
| See every range in a Google Cloud project, whoever started it | [Use the range monitor](../monitor.md) |
| Understand what happened | [Inspect evidence and results](results.md) |
| Investigate a failed run | [Troubleshoot](troubleshooting.md) |

**A live run provisions machines and may incur cloud and model charges.** Local checks exercise code without building an environment.
