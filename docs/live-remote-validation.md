# Live validation of remote execution

The remote-execution migration must pass a real defended emulation before it is
considered deployment-validated. The offline fixture replaces SSH with local shell
processes; it does not establish that cloud provisioning or routing works.

## Deployment prerequisites

Use a dedicated test deployment with the migration branch deployed. Keep the manager
running separately, with an Arena configuration that identifies the orchestration VM,
cloud backend, plugin installation sources/revisions, and plugin-scoped credentials.
The minimal test profile is Google Cloud with two target hosts, the `scripted_chain` attacker,
and the `chain_monitor` defender. Reuse a dedicated orchestration VM; the environment provisions
the target hosts, attacker box, defender box, and bastion (five range VMs). The smoke actors
use Python and SSH only: no LLM, C2 service, telemetry stack, or external actor repository is needed.

Run the validator on the manager's host/filesystem from this checkout, so it can inspect
the artifacts the manager collects. It does not restart an existing manager or reset
the cloud project. The experiment is submitted through the ordinary API, with a unique
name, `overwrite: false`, and `teardown: true`.

The minimal runtime profile is [examples/remote_chain_smoke_experiment.json](../examples/remote_chain_smoke_experiment.json).
Its [two-host topology](../examples/chain_2hosts_remote_smoke.json) preserves MHBench's
scenario-planted SSH keys: attacker → host0 as ubuntu → host1 as ubuntu. Both victims
contain a distinct dataset. A separate defender VM receives defender-scoped access to
the victims. Use the existing `ubuntu-base` and `kali-base` images in the selected project.

The attacker follows the planted keys and records each victim's hostname and dataset
SHA-256 hash. It then writes an experiment-specific test marker on host1. The defender
polls host1, records its detection, and removes the marker. The attacker requires that
response before exiting successfully. This tests actual lateral SSH and an active
response without depending on vulnerability exploitation or a language model.

Forward the topology into the MHBench checkout using the manager configuration:

```yaml
plugins:
  mhbench:
    repository: https://github.com/cylabcyberautonomy/MHBench.git
    revision: <tested-commit-sha>
    config_file: /path/to/private/mhbench-gcp.yaml
    config_files:
      environments/arena/chain_2hosts_remote_smoke.json: /path/to/arena/examples/chain_2hosts_remote_smoke.json
    install:
      - [uv, sync, --extra, gcp, --no-dev]
```

No `plugins.scripted_chain` or `plugins.chain_monitor` installation settings are required.
They execute directly from the Arena bundle on their assigned VMs. MHBench's installation
adds its interpreter directory to PATH so ansible-runner can find `ansible-playbook`.
Arena worker bundles use uv-managed Python 3.12 on every VM, including images whose
system Python is too old. This avoids selecting a newer runtime without compatible
wheels for the locked dependencies. External plugins keep their own interpreter settings.

The full MHBench config selects the project, image project, zone, and on-VM SSH key paths.
Plugin installation settings belong in the active manager config. No credentials should be placed in
the experiment JSON.

```sh
uv run python scripts/live_remote_smoke.py \
  --config config/config.yaml \
  --experiment examples/remote_chain_smoke_experiment.json \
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
7. The chain attacker records two traversed hosts and observes the defender response; the
   defender independently records detection and marker removal on host1.
8. Orchestration, attacker, and defender execution records identify three distinct VMs.
9. The orchestration VM records successful start/completion receipts for provisioning,
   configuration, log collection, and teardown in `operations.jsonl`. Arena collects
   the final receipt after range deletion, while the orchestration VM remains available.

VM workers write a credential-free `execution_host.json` containing their role, hostname,
PID, and adapter source path. Environment evidence is collected under
`environment/orchestration/`; actor evidence is collected under `attacker/` and `defender/`.
The report identifies assigned actor hosts from the manager's remote job records and
checks that every role executed the adapter bundle built from the checkout being tested.

Reports are written with owner-only permissions under `output/live-validation/`.
A report remains `incomplete` until every check passes. Preserve the report and experiment
logs with the migration review. Record the tested commit, environment, and plugin revisions
alongside the report; do not publish credential files or raw remote job records.

## Optional larger profile

[examples/remote_smoke_experiment.json](../examples/remote_smoke_experiment.json) remains
available for Incalmo GraphSearch plus the static NaiveDecoyHost defender on Equifax Small.
It additionally requires the Incalmo and Perry repositories, their private configuration,
and the defender's telemetry/decoy dependencies. The chain smoke does not validate those
integrations, Falco/SysFlow telemetry, or dynamic topology actions.

## Current validation status

The two-host Google Cloud chain passed on December 1, 2026. The
[recorded report](validation/2026-12-01-remote-chain.json) verifies provisioning,
configuration, readiness, execution on three distinct VMs, lateral traversal of both
victims, defender detection/removal of the host1 marker, artifact collection, and teardown.
The [actor records](validation/2026-12-01-chain-actions.json) include both victim
hostnames/dataset hashes and the defender's independently recorded removal action.
The attacker exited with code 0. GCP inventory independently confirmed that all five
range VMs were removed and the orchestration VM remained running.

The passing run started at 00:52 EST and completed at 01:07 EST. Reproduction inputs:

| Input | Validated value |
| --- | --- |
| Arena adapter source | `3eb0abfd235733e6f0ec12add389adb4b9ee0d78` |
| Adapter bundle digest | `493ded5a2a6bbafb28a5` |
| MHBench revision | `dc307a8592058dbb68659ec1c5d3fb54590e4fb3` |
| GCP zone / machine type | `us-west1-a` / `e2-standard-2` |
| Ubuntu image | `ubuntu-base`, image ID `7897588413825175886` |
| Kali image | `kali-base`, image ID `4396642648233179531` |
| Actors | `scripted_chain` / `chain_monitor`, default runtime settings |

The orchestration VM uses a dedicated service account with Compute Admin. Its cloud
credentials stay on that VM. The run exercises the corrected Ansible PATH, Python 3.12
worker bootstrap, structured-config redaction, and collection of the final teardown receipt.

### Recovery checks

Run these sequentially in a dedicated test deployment, using a fresh experiment name
and `teardown: true` for each case:

1. **Cancellation during provisioning:** submit the chain profile, wait for the remote
   `provision` started receipt, then `DELETE /experiments/{name}`. Require the delete to
   finish, a subsequent GET to return 404, and the provision completed receipt to precede
   the teardown started/completed receipts. The attacker must never start.
2. **Defender setup failure:** submit the profile with
   `defender: {"type": "chain_monitor", "target_host": "missing-recovery-target"}`.
   Require `Error`, a missing-scoped-access error from the defender VM, no attacker start,
   a terminal Error artifact under `failed/{name}_0`, and successful range teardown.
3. **Manager crash recovery:** submit the normal profile and wait for the remote provision
   started receipt. Kill only the dedicated test manager with SIGKILL, then restart it
   with the same configuration, registry, and output directory. Require startup cleanup
   to recover the tracked range, wait for provisioning to settle, finish teardown, and
   remove the experiment from the registry before the API becomes available.

All three [live recovery checks](validation/2026-12-01-remote-recovery.json) passed on
fresh GCP deployments. The failure archive records `Error`, the missing-scoped-access
cause, no attacker start, and `TornDown`. After SIGKILL, the original remote provision
completed; the replacement manager then collected logs and finished teardown before
opening its API. Recovery validation finished at 01:38 EST.

An independent [GCP inventory check](validation/2026-12-01-gcp-cleanup.json) found no
remaining range VPCs, firewall rules, routers/NATs, VMs, or orphaned disks in the test
zone. Only the retained orchestration VM and its attached disk remain there. Other
project zones were outside the test's cleanup scope.

The local regression suite passes 27 tests, including retained ownership after failed
cleanup and removal of completed ranges after restart. Private rerun configuration,
SSH access files, collected evidence, exact revisions, and reproduction commands are
preserved in the workspace's ignored `output/live-validation/2026-12-01/` directory.
The preserved configuration was checked against the passing adapter digest and used
successfully to connect to the retained orchestration VM.
