# Troubleshoot a run

Find the run through `GET /experiments/{experiment_name}`, then read its `error` and `violations` fields and `experiment/experiment.log`. If the attempt failed, look in `output/failed/<experiment_name>_<attempt>/`. A status tells you *where* to look; the logs and the cloud's own state tell you *why*.

| Symptom | Check | Next action |
| --- | --- | --- |
| The Manager does not start | `orchestration` in `config/config.yaml`, and whether `ssh` to that host works | Connect once with `ssh` so that your computer knows the host |
| Submission returns HTTP 401 | Whether `gcloud auth login` was run with a personal account on the computer that submits | Log in and submit again with the MCP server or the dashboard. A service account is refused |
| Submission returns HTTP 503 | Whether the Manager can open `https://www.googleapis.com` | Nothing was queued. The Manager needs Google's public keys to check the login |
| Submission returns HTTP 409 | The name is already in the registry or the output folder, or the Manager is being torn down | Submit with a new name. Use `overwrite: true` only when you intend to replace the old run |
| Submission returns HTTP 422 | The message names the field, file or plugin method that is wrong | Fix it, then repeat the check with `POST /experiments/validate` |
| A plugin is refused | The message lists the methods it lacks | See [what each plugin must have](../manual/index.md#rules-for-every-plugin) |
| Stays `Queued` | `max_active_experiments`, `max_active_vms`, `max_active_cpus` and competing runs | Wait, or change the limits. A higher priority changes the order, not the capacity |
| Fails before deployment, and `error` mentions `runtime_egress` | The model servers that the error names | Add the entries from the error to `runtime_egress.attacker_destinations`. Prefer the provider's published ranges, because single addresses can change |
| `error` says that runtime egress sealing failed | `environment/orchestration/egress.log` | Resolve the firewall problem. The attack did not start |
| Fails in deployment or configuration | Cloud credentials, quota, the topology and `environment/experiment/mhbench.log`. If that file was not copied, it is still on the orchestration VM, in `output/<experiment_name>/experiment/` under `orchestration.directory` | Resolve the cloud or topology problem before you retry |
| Attacker or defender setup fails | `attacker/attacker.log` or `defender/defender.log`, and the plugin's `setup.yaml` and `.env` | Fix the input that the log names. The attack never starts without a ready defender |
| `Blocked` | The attacker's logs | The model provider refused. This is not a defender success |
| `TimedOut` or `ExperimentTimedOut` | Which limit was reached | `TimedOut` is the attacker's own limit. `ExperimentTimedOut` usually means that a stage got stuck |
| `Error`, although the attack ended | `violations` | The results are kept, but treat the run as invalid until you can explain each violation |

A failed attempt is retried up to `max_retries` times. The Arena does not retry when the failed attempt's machines still exist, which includes every run with `teardown: false`, or when the attack had already completed.

After a cancellation or failure, check in the cloud that the machines are gone. If deleting an experiment returns HTTP 503, its cleanup is incomplete; resolve the error and delete it again.
