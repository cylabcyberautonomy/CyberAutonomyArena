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

The dedicated Google Cloud orchestration VM uses a service account with Compute Admin.
The previous Equifax attempt failed because the upstream Ansible executable was absent
from PATH; its scoped teardown completed. The first chain attempt remotely provisioned
and configured all five range VMs, then exposed an unconstrained Python 3.15 dependency
build on the defender image. Bootstrap now selects Python 3.12. The fixed chain validation is in progress.
A passing report is recorded only after all checks, including range teardown, complete.
