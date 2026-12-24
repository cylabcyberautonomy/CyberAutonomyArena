# Reference

| You need | Where it is |
| --- | --- |
| Every configuration file and how they combine | [Configuration reference](https://cylabcyberautonomy.github.io/CyberAutonomyArena/configuration/) on the current site; [short version](../run/configuration.md) here |
| Every Manager setting | [`config/example_config.yaml`](../../config/example_config.yaml) and [`arena/config.py`](../../arena/config.py) |
| The options of one plugin | The `example_config.json` in its folder, or `GET /plugin-configs` for the schemas of all plugins |
| The methods that a plugin writes | [Attacker](../plugins/attacker.md), [defender](../plugins/defender.md) and [environment](../plugins/environment.md) contracts |
| Statuses and output files | [Inspect evidence and results](../run/results.md) |
| Blocking Internet access during an attack | [Runtime egress](https://cylabcyberautonomy.github.io/CyberAutonomyArena/runtime-egress/) on the current site; [summary](../understand/security.md#cutting-off-internet-access) here |
| Which upstream versions were checked | [Upstream configuration audit](https://cylabcyberautonomy.github.io/CyberAutonomyArena/upstream-config-audit/) on the current site |

## HTTP API

| Request | What it does |
| --- | --- |
| `GET /experiments` | List every registered experiment |
| `GET /experiments/{experiment_name}` | Show one, including `status`, `certified` and `violations` |
| `POST /experiments/validate` | Check an experiment without queueing it |
| `POST /experiments` | Check and queue one experiment |
| `POST /experiments/batch/validate` | Check several experiment files |
| `POST /experiments/batch` | Queue several, or none if one is invalid |
| `POST /experiments/{experiment_name}/priority` | Change its place in the queue, from 0 to 1000 |
| `DELETE /experiments/{experiment_name}` | Cancel it, delete its machines and remove it from the registry |
| `GET /plugin-configs` | Schemas of every plugin's options |
| `GET /plugin-schemas` | Dashboard form of every attacker and defender |
| `GET /environment-specs` | Topologies available on the orchestration VM |
| `GET /manager` | Status of the Manager |
| `POST /manager/teardown` | Clean up every experiment, then delete the orchestration VM |
