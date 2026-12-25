# Experiment lifecycle

An experiment passes through provisioning, agent preparation, engagement and cleanup. The critical ordering rule is simple: **when a defender is selected, it must be armed and running before the attacker starts**. Starting a defender process alone does not mean it is ready to defend.

| Stage | Owner and action | What can go wrong |
| --- | --- | --- |
| Admit | Manager asks the environment for the size of every machine and waits for room within its limits. If the run will cut off Internet access, it first checks that the attacker can still reach its AI model | The capacity estimate fails; a model server is not allowed; the run waits in the queue |
| Provision | Environment creates the machines and network, including the foothold and defender box at the sizes their plugins declare | Backend provisioning fails |
| Configure | Environment configures hosts and issues a separate key for each side. MHBench tries each key on every machine | A host cannot be configured, or a key opens a machine that it should not |
| Prepare attacker | Attacker plugin prepares its foothold and reports ready. The attack does not start yet | Setup fails |
| Arm defender | If selected: the environment opens the ports that the defender declared, defender setup completes, and its program starts | Arming fails; the attempt fails instead of becoming an undefended run |
| Seal | If the experiment asks for it, the environment [cuts off Internet access](security.md#cutting-off-internet-access) | The restriction cannot be applied; the attack never starts |
| Engage | Arena starts the attacker; the defender runs until the attack is over | The attacker exits with an error, reaches its time limit or is refused by its model provider; the defender stops early |
| Collect | Environment and plugins copy their logs while the machines still exist | Some logs are missing. Cleanup continues, but the run is not certified |
| Tear down | Environment removes the machines and network, then asks the cloud whether anything is left | Resources remain. The run is not certified |

A run moves through the statuses `Queued`, `Deploying`, `Deployed`, `Configuring`, `Configured` and `Running`. Both sides are prepared while the status is `Configured`. It ends as `Finished`, `TimedOut`, `Blocked`, `ExperimentTimedOut` or `Error`; [Inspect evidence and results](../run/results.md#what-each-status-means) explains each one.

## The defender readiness gate

Defender `setup()` completes the work needed before an attack begins, such as establishing its detection service or planting decoys. The Arena waits for it to return, starts the defender's program, checks that it is running, and only then starts the attacker. An error in setup fails the attempt.

The Arena cannot tell whether `setup()` was truthful. A plugin that launches a background installer and returns before it completes has violated the readiness contract, even though its process started. See the [defender plugin contract](../plugins/defender.md).

## What a finished run guarantees

`Finished` and `TimedOut` are given only to a run that kept every guarantee below. The result records this as `certified: true`. Otherwise `violations` lists what went wrong.

| Guarantee | When it is broken |
| --- | --- |
| Every plugin writes each required step, with the Arena's arguments, and leaves the Arena's own methods alone | The plugin is refused, with the reason, when an experiment selects it |
| The environment reports the size of its machines and really deploys them | The attempt fails |
| Each side has its own key, for its own machines only, and the attacker is not told about the defender box | The attempt fails before either side is set up |
| The attacker is ready and the defender is running immediately before the attack | The attack never starts |
| A requested egress restriction is applied before the attack | The attack never starts |
| The defender runs until the attack is over | The attack is stopped and the attempt fails |
| The attacker's program ends normally or at its time limit | The attempt fails |
| Both sides stop, all logs are copied, and nothing is left in the cloud | The run ends as `Error`, with its results kept |
| Every stage was reached, in order | The run ends as `Error`, with its results kept |

With `teardown: false` the machines are meant to remain, so their removal is not required.

A certified run does **not** mean that the attacker achieved an objective. The separate [`outcome`](../run/results.md#did-the-attacker-meet-its-objective) records that when the environment can judge it. The Arena also cannot establish:

- whether `setup()` was truthful about being ready, or whether an attacker that ended normally did useful work;
- whether a file named as evidence really shows what the environment concluded from it;
- whether a plugin's tool met a problem that the plugin did not report;
- whether `teardown()` stopped everything that the plugin started. What it missed disappears with the machines, so with `teardown: false` it keeps running;
- whether MHBench emptied the logs of a host that became unreachable between the key check and the log reset.

The checks are in [`guarantees.py`](../../arena/experiment/guarantees.py) and [`plugin_contract.py`](../../arena/plugin_contract.py).

## Failure and retries

An attempt that fails before or during the attack is torn down and retried, up to `max_retries` times. Each attempt starts with nothing recorded by the last one, and the failed attempt's folder moves to `failed/`. A run whose attack completed is never repeated automatically.

Two time limits apply. `attacker_timeout_seconds` limits the attack and ends it as `TimedOut`. `experiment_timeout_seconds` limits a whole attempt, 6 hours unless configured, and ends the run as `ExperimentTimedOut`. Time spent in the queue does not count.

`teardown: false` deliberately keeps the machines for investigation. They cost money until you delete the experiment. Such a run is not retried.

An experiment submitted with `lease_seconds` is also deleted, machines included, when its client [stops renewing the lease](../configuration.md#clients-that-submit-experiments). This applies with `teardown: false` too.

See [Inspect evidence and results](../run/results.md) for a practical inspection procedure and [Results and evidence](results.md) for interpretation.
