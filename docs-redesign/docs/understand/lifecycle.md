# Experiment lifecycle

An experiment passes through provisioning, agent preparation, engagement and cleanup. The critical ordering rule is simple: **when a defender is selected, its setup must finish before the attacker starts**. Starting a defender process alone does not mean it is ready to defend.

| Stage | Owner and action | What can go wrong |
| --- | --- | --- |
| Admit | Manager asks the environment for capacity and waits for an available slot | Configuration or capacity estimate fails; the run waits in queue |
| Provision | Environment creates machines and network | Backend provisioning fails |
| Configure | Environment configures hosts and issues setup access | Provisioned machines exist but services or credentials are not ready |
| Prepare attacker | Attacker plugin prepares its foothold and reports readiness | Setup fails, including a required local dependency |
| Arm defender | If selected, defender setup completes and reports readiness; the environment opens declared ingress | Defender or its telemetry is not ready; the run fails instead of becoming an undefended run |
| Engage | Arena starts attacker and records its process and start time; defender runs concurrently | Attacker exits with an error, exceeds a time limit or is blocked by provider policy |
| Collect | Environment and plugins attempt to retrieve their logs while machines still exist | Some logs can be missing even when execution completed |
| Tear down | Plugins stop; environment removes machines and network | Resources may remain if teardown fails or was disabled |

The exact statuses exposed by the archived runner include `Queued`, `Deploying`, `Deployed`, `Configuring`, `Configured`, and `Running`. Terminal outcomes include `Finished`, `Error`, `TimedOut`, `Blocked`, and `ExperimentTimedOut`; retries may expose `Retrying`. `Finished` means the attacker process completed successfully and cleanup was attempted. It does **not** mean the attacker achieved an objective. Inspect the goal evidence separately.

## The defender readiness gate

Defender `setup()` is responsible for completing work needed before an attack begins, such as establishing its detection service or planting decoys. When setup returns, the plugin emits `READY`. The Arena waits for this signal before starting the attacker. A setup exception fails the defended run; it does not silently continue without a defender.

The distinction is observable. Compare the defender's ready timestamp with the attacker's start timestamp. If your defender plugin launches a background installer and returns before installation completes, it has violated the readiness contract even if the process started successfully. See the [defender plugin contract](../plugins/defender.md).

## Collection and failure

The Arena collects environment logs and agent logs before deleting the network. In the archived implementation collection is best effort: a collection error is logged and cleanup continues. Thus a terminal status alone cannot certify that every evidence file exists. Errors can trigger a retry after teardown; consult the attempt log and `Retrying` state rather than combining data from different attempts as though it were one uninterrupted run.

`teardown: false` deliberately preserves the environment and attacker side resources for investigation. Operators must account for those retained resources. See [Run results](../run/results.md) for a practical inspection procedure and [Results and evidence](results.md) for interpretation.

Source basis: the November 2026 repository snapshot (`arena/experiment/runner.py`, `cleanup.py`, `models.py`). Check current code before promising particular timeouts or retry behavior to users of a newer deployment.
