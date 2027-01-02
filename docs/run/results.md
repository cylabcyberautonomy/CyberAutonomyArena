---
hide:
  - toc
---

# Inspect evidence and results

A result is a record of what happened. It is not a verdict on whether an attacker or defender was good. Pick a step to follow the evidence in the order in which to read it, or select any box for details.

<div id="results-diagram"><noscript>The diagram needs JavaScript. The text below covers the same ideas.</noscript></div>

## Start here

Start with `GET /experiments/{experiment_name}`. Read three fields together:

| Field | What it tells you |
| --- | --- |
| `status` | Which stage the run reached, or how it ended |
| `certified` | `true` only if the run kept every guarantee that the Arena checks. `null` until the run ends |
| `violations` | What broke those guarantees, in words |

`error` adds the reason for a failure. None of these fields says whether the attacker met a goal or the defender prevented it.

## Did the attacker meet its objective?

`outcome` answers this separately. It says `met` or `not_met`, with the collected files that show it, or `unknown`. Only the environment can decide it, after the logs are collected. The attacker's and defender's own claims do not count. MHBench does not judge objectives yet, so its runs always say `unknown`: read the evidence yourself.

An experiment that you deleted is no longer in the API. Its output folder stays on disk, and `experiment/experiment_result.json` holds the same fields for a run that ended on its own.

## What each status means

| Status | Meaning |
| --- | --- |
| `Queued` | Waiting for capacity |
| `Deploying`, `Deployed` | The machines are being created, then exist |
| `Configuring`, `Configured` | The machines are being set up, then are ready. The attacker and defender are installed after this |
| `Running` | The attack is running |
| `Retrying` | An attempt failed and the next one is about to start |
| `Finished` | The attacker's program ended normally, and the run is certified |
| `TimedOut` | The attacker reached its time limit, `attacker_timeout_seconds`, and the run is certified |
| `Blocked` | The attacker's LLM provider refused to continue |
| `ExperimentTimedOut` | The whole run reached its time limit, `experiment_timeout_seconds` |
| `Error` | Something failed and no retry followed, or the attack ended but the run could not be certified |

The last case matters when you count results. A run whose attack completed can still end as `Error`, for example because a host's logs were not copied. Its results are kept, and `violations` says what is missing. [Valid experiments](../manual/valid.md) lists the guarantees.

Never count every ending except `Finished` as a failed attack:

- `Blocked` means that the model provider refused, which is very different from an attack stopped by the defender.
- `ExperimentTimedOut` usually means that a stage got stuck.
- `Error` can mean that a stage failed, or that the attack ended but the run is not valid. `violations` tells them apart.

## Where the files are

Each run writes to `output/<experiment_name>/`. The Manager's `output_dir` changes that location, and an experiment can override it.

| Path within the run directory | What it records | What it cannot establish alone |
| --- | --- | --- |
| `experiment/experiment_config.json` | The plugins and settings that were submitted | That an external service, such as a model endpoint, was unchanged |
| `experiment/experiment_result.json` | Status, `certified`, `violations`, `outcome` and the time of every stage | Whether an `unknown` outcome was a success or a failure |
| `experiment/experiment.log` | Manager lifecycle messages | Whether a security goal was achieved |
| `environment/experiment/mhbench.log` | Output of the MHBench environment while it built the network | Whether the machines behaved as intended |
| `attacker/attacker.log` | Output of the attacker's program | Ground truth about network state |
| `defender/defender.log` | Output of the defender's program | That a decision actually stopped an attacker |
| `environment/orchestration/egress.json` | The outbound restrictions that were applied, if the experiment asked for any | That no traffic left by another route, such as DNS |
| `environment/environment/<host>/` | Each host's own logs, such as `auth.log`, `syslog` and `audit.log` | Complete visibility across all hosts |

The environment plugin runs on the orchestration VM, and `environment/` is a copy of its output folder there. That is why `environment` appears twice in the path to the host logs.

Plugins can add files of their own, such as an action trace or a C2 server log.

When an attempt fails and its machines were deleted, its folder moves to `failed/<experiment_name>_<attempt>/` beside the other runs. If a retry follows, it starts with an empty folder. Never combine files from two attempts.

A process exit, a detected alert, an attempted exfiltration and a verified attacker goal are different observations. Compare the submitted settings with the runtime record and the host evidence before you draw conclusions.

## Compare runs

- **Change one thing.** To compare defenders, keep the attacker, topology, objective, time limits and scoring the same.
- **Repeat.** Agents behave differently each time. Use the `trial` number to label repeats.
- **Write your scoring rules down first.** The Arena has no universal success metric.
- **Report runs that are not valid,** with their reason, beside the scores. Do not drop them silently.
- **Keep what the result folder lacks:** each plugin's `setup.yaml`, which pins its upstream commit, and the versions of any outside model or service.
- **Keep a record of the defender's changes.** If it added decoys or rebuilt hosts, the topology no longer describes what the attacker met.

Continue with [troubleshooting](troubleshooting.md) if the run stopped early or a file that you expected is absent.
