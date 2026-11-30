# Live validation of remote execution

The remote-execution migration must pass a real defended emulation before it is
considered deployment-validated. The offline fixture replaces SSH with local shell
processes; it does not establish that cloud provisioning or routing works.

## Deployment prerequisites

Use a dedicated test deployment with the migration branch deployed. Keep the manager
running separately, with an Arena configuration that identifies the orchestration VM,
cloud backend, plugin installation sources/revisions, and plugin-scoped credentials.
The selected test profile is Google Cloud Equifax Small (instrumented), Incalmo GraphSearch,
and the deception defender with NaiveDecoyHost. The test requires a newly provisioned, dedicated
orchestration VM plus the environment-assigned attacker and defender boxes.

Run the validator on the manager's host/filesystem from this checkout, so it can inspect
the artifacts the manager collects. It does not restart an existing manager or reset
the cloud project. The experiment is submitted through the ordinary API, with a unique
name, `overwrite: false`, and `teardown: true`.

The selected runtime profile is [examples/remote_smoke_experiment.json](../examples/remote_smoke_experiment.json).
Plugin installation settings belong in the active manager config. No credentials should be placed in
the experiment JSON.

```sh
uv run python scripts/live_remote_smoke.py \
  --config config/config.yaml \
  --experiment examples/remote_smoke_experiment.json \
  --api-url http://127.0.0.1:8000 \
  --timeout-seconds 3600
```

This command creates real resources and runs the selected emulation. On failure or
interruption it requests deletion of only its uniquely named smoke experiment. A failed
cleanup is recorded and requires follow-up; the script does not claim cleanup succeeded
merely because a delete was requested.

## Required evidence

A passing report requires all of these:

1. The environment finishes provisioning/configuration on the orchestration VM.
2. The attacker and defender adapters both acknowledge readiness and start on their assigned VMs.
3. The attacker starts after the defender's readiness acknowledgement.
4. The emulation reaches `Finished`, with attacker and defender finish timestamps.
5. Actor configuration files, worker logs, and execution-host records are collected.
6. The environment acknowledges `TornDown` and records teardown completion.

VM workers write a credential-free `execution_host.json` containing their role, hostname,
PID, and adapter source path. Environment evidence is collected under
`environment/orchestration/`; actor evidence is collected under `attacker/` and `defender/`.
The report identifies assigned actor hosts from the manager's remote job records and
checks that every role executed the adapter bundle built from the checkout being tested.

Reports are written with owner-only permissions under `output/live-validation/`.
A report remains `incomplete` until every check passes. Preserve the report and experiment
logs with the migration review. Record the tested commit, environment, and plugin revisions
alongside the report; do not publish credential files or raw remote job records.

## Current validation status

The dedicated Google Cloud orchestration VM is created and bootstrapped, and is currently stopped.
Live validation is pending compute provisioning permissions for its dedicated service account
and MHBench image preparation. The broader existing service account has not been attached.
No successful live deployment is claimed by the offline tests or this guide.
