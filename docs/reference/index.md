# Reference

| You need | Where it is |
| --- | --- |
| Every configuration file and how they combine | [Configuration reference](../configuration.md); [short version](../run/configuration.md) |
| Every Manager setting | [`config/example_config.yaml`](../../config/example_config.yaml) and [`arena/config.py`](../../arena/config.py) |
| The options of one plugin | The `example_config.json` in its folder, or `GET /plugin-configs` for the schemas of all plugins |
| The methods that a plugin writes | [Attacker](../plugins/attacker.md), [defender](../plugins/defender.md) and [environment](../plugins/environment.md) plugins |
| Statuses and output files | [Inspect evidence and results](../run/results.md) |
| Blocking Internet access during an attack | [Runtime egress](../runtime-egress.md); [summary](../manual/isolation.md#cutting-off-internet-access) |
| Which upstream versions were checked | [Upstream configuration audit](../upstream-config-audit.md) |
| Keys, isolation and known gaps in detail | [Isolation guarantees](../manual/isolation.md) |
| Who submitted an experiment | [Who is submitting](../configuration.md#who-is-submitting) |

## HTTP API

| Request | What it does |
| --- | --- |
| `GET /experiments` | List every registered experiment |
| `GET /experiments/{experiment_name}` | Show one, including `status`, `certified`, `violations` and `submitted_by` |
| `POST /experiments/validate` | Check an experiment without queueing it. Needs no login |
| `POST /experiments` | Check and queue one experiment. Needs a `gcloud` login token |
| `POST /experiments/batch/validate` | Check several experiment files |
| `POST /experiments/batch` | Queue several, or none if one is invalid. Needs a `gcloud` login token |
| `POST /experiments/{experiment_name}/priority` | Change its place in the queue, from 0 to 1000 |
| `DELETE /experiments/{experiment_name}` | Cancel it, delete its machines and remove it from the registry |
| `GET /plugin-configs` | Schemas of every plugin's options |
| `GET /plugin-schemas` | Dashboard form of every attacker and defender |
| `GET /environment-specs` | Topologies available on the orchestration VM |
| `GET /manager` | Status of the Manager |
| `POST /manager/teardown` | Clean up every experiment, then delete the orchestration VM |

The [MCP server](../mcp.md) and the [dashboard](../run/dashboard.md) send the login token for you. Without a valid one, the Manager refuses the submission with HTTP 401.
