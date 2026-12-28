# Operate the Arena

The Arena Manager is a service with effects beyond its own process. Know what starting and stopping it does before you share a Manager or a cloud account.

## Starting, stopping and removing

| Action | Experiments in the registry | Orchestration VM |
| --- | --- | --- |
| Start the Manager | Leftover experiments are cancelled and their machines deleted | Prepared for use |
| Stop the Manager normally | Same as at start, including experiments that are still running | Kept |
| `DELETE /experiments/{experiment_name}` | That one experiment is cancelled and its machines deleted, even with `teardown: false` | Kept |
| `POST /manager/teardown` | All are cancelled and deleted, including those with `teardown: false` | **Deleted** |

Starting and stopping keep the machines of experiments submitted with `teardown: false`. Those machines continue to cost money until you delete the experiment.

Cleanup covers only the experiments in this Manager's registry. It never resets the whole cloud project.

## Remove everything

`POST /manager/teardown` needs to know which VM it may delete. Set `orchestration.vm` in `config/config.yaml` to the VM's cloud identity; without it the request is refused with HTTP 422.

```bash
curl --fail-with-body -X POST http://localhost:8000/manager/teardown
curl --fail-with-body http://localhost:8000/manager
```

The second command must report `torn_down`. If any experiment cannot be cleaned up, the Manager keeps the VM, because recovery needs it, and returns HTTP 503. Resolve the failure and send the request again. Afterwards the API still answers status requests but accepts no new experiments.

Use a dedicated VM for smoke tests, tear the Manager down after every one, and check in the cloud that nothing remains. The [testing guide](../testing.md#required-cleanup-after-smoke-runs) has the full procedure.

## Common questions

| Question | Setting in `config/config.yaml` |
| --- | --- |
| How many experiments run at once? | `max_active_experiments`, 25 unless changed. `max_active_vms` and `max_active_cpus` add optional limits |
| How often is a failed attempt retried? | `max_retries`, 3 unless changed |
| When is a stuck run stopped? | `experiment_timeout_seconds`, 6 hours for each attempt unless changed. Time in the queue does not count |
| Where are the state and the results? | `registry_path` and `output_dir` |

Cloud credentials for experiments belong on the orchestration VM and in the environment plugin's own files. Only `POST /manager/teardown` uses the cloud login of the computer that runs the Manager.

Submitting an experiment needs a person's [`gcloud` login](../configuration.md#who-is-submitting), and any Google account is accepted. The rest of the Manager's HTTP API, including deletion, has no authentication. Keep it bound to `127.0.0.1`, or restrict who can reach it.
