# Troubleshoot a run

Find the run through `GET /experiments/{experiment_name}`, then read its `error` field and `experiment/experiment.log` in the configured output directory. A status tells you *where* to look; the logs and underlying cloud state tell you *why*.

| Symptom | Check | Next action |
| --- | --- | --- |
| Submission returns HTTP 409 | Name already in registry or output directory | Submit with a new name. Reuse a name with `overwrite: true` only when you intend to replace the registered run. |
| Submission returns validation error | Environment plugin name, attacker plugin name/spec, required plugin fields | Compare with registered plugins and the schema of the selected plugin. |
| Stays `Queued` | Admission limit, resource capacity, competing work | Check Manager logs and capacity settings; a higher priority affects admission order, not available capacity. |
| Fails in deployment/configuration | Backend credentials, quota, topology file, MHBench logs | Resolve the backend or topology issue before retrying. |
| Defender cannot start | Defender box in topology, plugin checkout, defender readiness logs | Use an instrumented topology with a defender box and verify the defender's prerequisites. |
| `TimedOut` or `ExperimentTimedOut` | Attacker timeout versus whole-run timeout | Distinguish an attacker cap from a lifecycle hang using timestamps and `error`. |
| `Finished` but expected evidence missing | Plugin output directory and post-run collection logs | Treat the result as incomplete until the missing evidence is explained. |

The Manager API supports `GET /experiments` for all registered runs, `GET /experiments/{name}` for one run, and `DELETE /experiments/{name}` to cancel and remove a run. After cancellation or failure, check that resources were actually torn down in the configured backend; a requested teardown is not proof that cloud cleanup succeeded.

<!-- Sources: Nov 2026 repository snapshot, arena/api/experiments.py, arena/experiment/manager.py, arena/experiment/models.py. Verify status transitions and backend behavior against current revision. -->
