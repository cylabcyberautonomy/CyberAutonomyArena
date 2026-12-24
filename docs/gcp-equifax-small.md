# GCP Equifax Small with Incalmo LLM and reactive credentials

This workflow selects the `mhbench` environment on Google Cloud, the
`incalmo_llm` attacker, and the `deception` defender using `ReactiveLayered`.
The deception runner maps that strategy to `ReactiveCredentials` telemetry analysis.
`ReactiveStandalone` is another supported strategy using that same analysis; it is
not the strategy selected by this example.

The checked-in composition is
[`gcp_equifax_small_reactive.yaml`](../config/experiments/gcp_equifax_small_reactive.yaml).
Its submission envelope is
[`gcp_equifax_small_reactive.request.json`](../config/experiments/gcp_equifax_small_reactive.request.json).
No deployment is needed to inspect the files or perform standalone local validation.

## 1. Supply Arena's connection settings

From the Arena repository root, install locked dependencies and create the local
Arena config:

```sh
uv sync --locked --no-dev
cp config/example_config.yaml config/config.yaml
```

Set `arena_host_ip` to Arena's address reachable from the experiment and configure
`orchestration.host`, SSH user/key, and writable directory for the Linux orchestration
VM. These are connection descriptions; reading them does not open a connection.
The orchestration VM must have access to the selected Google Cloud project, repository
sources, dependency registries, and supported images. No such access is tested by local
composition.

## 2. Supply three plugin input sets

| Plugin folder | Installation metadata | Full native configuration | Environment |
| --- | --- | --- | --- |
| `arena/environment/plugins/mhbench` | `setup.yaml` | `example_config_gcp.json` | `.env` |
| `arena/attacker/plugins/incalmo_llm` | `setup.yaml` | `example_config_sonnet.json` | `.env` |
| `arena/defender/plugins/deception` | `setup.yaml` | `example_config_reactive.json` | `.env` |

Copy `example_setup.yaml` to `setup.yaml` and `.example.env` to `.env` in each folder.
The experiment references the complete config examples directly by file path. To
customize a variant, copy it to any JSON/YAML filename and update that role's
`experiment_config` path. Relative paths resolve from the experiment YAML. No
`repository.json`, `repository.yaml`, or separate experiment-delta files are needed.
Setup's `commit` is the exact Git commit SHA checked out on the assigned VM.

The [upstream audit](upstream-config-audit.md) records the pinned GitHub sources.
The full GCP config uses region `us-central1`, zone `us-central1-a`, ADC credentials,
and the VM's `~/.ssh/id_ed25519` key. Export `GOOGLE_CLOUD_PROJECT` in the Arena process;
Hydra resolves that actual project ID into the complete native config at submission.
The project must already contain the compiled MHBench range images and allow the
orchestration VM's service identity to provision them. `.env` does not set variables
in Arena's own process. Adjust region, zone, keys, and image mapping for your deployment.

The selected topology is `environments/instrumented/equifax_small_instrumented.json`,
relative to the VM's MHBench checkout. The pinned topology contains separate attacker
and defender hosts. MHBench's installer adds its `gcp` Python extra automatically.

The example uses relay IP `10.0.1.10`. Change
`environment.arena_vars.backend.gcp_relay_ip` if the topology's victim-reachable management
address differs. Configure `gcp_flavor_cpu_cost` and Arena's CPU budget if using
CPU-based quota admission.

Use the orchestration VM's appropriate Google service identity, or explicitly stage
a credential file. For the latter, an MHBench setup file can include:

```yaml
config_files:
  service-account.json: ~/.config/arena_vars/gcp-service-account.json
```

Its `.env` can then contain `GOOGLE_APPLICATION_CREDENTIALS=service-account.json`.
Leave native `gcp.credentials_file` null to use ADC, which honors this variable.
MHBench's CLI runs from the staged checkout. The credential contents stay outside
Hydra's public config tree and are forwarded only to the environment VM. Google IAM
permissions and quota are not checked by local composition.

Put the selected Incalmo providers' credentials in the attacker's `.env`; this example
uses `ANTHROPIC_API_KEY` for its planning/execution model. Put only variables needed
by the defender's pinned implementation in its separate `.env`. An empty defender
dotenv is valid if no variables are needed. Do not forward cloud management credentials
to the attacker or defender; scoped environment actions are the defender's cloud interface.
Perry's native model still requires the legacy `openstack_config` key name/path block.
It is retained for schema compatibility; the remote orchestrator used by this workflow
does not read those credentials. Leave the optional Caldera/Incalmo/MHBench integration
blocks null unless using them directly. The reactive credential strategy needs no LLM key.

## 3. Inspect what this one experiment changes

The preset selects three Hydra groups and overrides:

| Branch | Value |
| --- | --- |
| `environment.config.backend` | `gcp` |
| `environment.arena_vars.environment_spec` | `environments/instrumented/equifax_small_instrumented.json` |
| `attacker.config.strategy.planning_llm` | `claude-sonnet-4-6` |
| `attacker.config.strategy.execution_llm` | `claude-sonnet-4-6` |
| `attacker.config.strategy.abstraction` | `incalmo` |
| `defender.arena_vars.strategy` | `ReactiveLayered` |
| `defender.arena_vars.arsenal` | Two `DeployDecoy` and two `HoneyCredentials` allocations |
| `experiment.teardown` | `true` |

All native settings come from the three selected complete configs.
Model/strategy aliases used by the Incalmo runner are derived from its native config;
they do not have competing experiment defaults. Perry strategy selection belongs to
its Arena wrapper, so it is explicitly under `arena_vars` rather than its global engine config.
In the audited Perry strategy, restores are counted and throttled; `RestoreServer`
does not impose an arsenal budget, so the preset does not claim to cap restores.

## 4. Validate locally without deploying

```sh
uv run python -m arena.composition \
  --arena-config config/config.yaml \
  --config config/experiments/gcp_equifax_small_reactive.yaml
```

This produces a redacted composed preview with `valid: true` and
`deployment_started: false`. It reads local files, validates required inputs and typed
adapter options, and checks Hydra composition. It never starts Arena's server lifespan,
SSH, cloud requests, a registry entry, or a scheduled job. A failed check exits nonzero.

An optional last override uses the same command with, for example:

```sh
--override 'defender.arena_vars.strategy=ReactiveStandalone'
```

The upstream URLs, commit contents, topology presence, and example schemas were checked
without deployment. VM access, image compatibility, model authorization, GCP routing,
IAM/quota, and real reactive decoy behavior still require a live verification run.
CI composes this preset with the audited examples and validates the resulting native
objects, in addition to testing synthetic configuration edge cases.

## 5. Submit only when you intend to deploy

The remaining steps describe a future real run. They are not part of the local validation
command. Starting the server performs its normal orchestration-worker bootstrap and
recovery cleanup, so do not start it merely to get an entirely local preview.

When ready to run, start the configured manager as usual and submit the envelope:

```sh
uv run uvicorn arena.main:app --port 8000
```

From another terminal, optionally validate against the running server without queueing:

```sh
curl -X POST http://localhost:8000/experiments/validate \
  -H 'Content-Type: application/json' \
  --data @config/experiments/gcp_equifax_small_reactive.request.json
```

The actual deployment-triggering submission is:

```sh
curl -X POST http://localhost:8000/experiments \
  -H 'Content-Type: application/json' \
  -H "X-Arena-Submitter: $(gcloud config get-value account 2>/dev/null)" \
  --data @config/experiments/gcp_equifax_small_reactive.request.json
```

It returns the experiment name and `Queued` after successful validation. Arena captures
private native files, environment inputs, and commits before scheduling; edits to
local defaults after that point affect future submissions.

## 6. The lifecycle a submitted run would follow

1. Prepare the environment adapter and pinned MHBench checkout on the orchestration VM.
   Write its effective native config and `.env` before dependency installation. Resolve
   the topology and reserve admission capacity.
2. Ask MHBench to provision the GCP range under this experiment's project name, then
   configure the hosts and issue separate scoped attacker/defender access.
3. Prepare the pinned Incalmo checkout/config/env on the assigned attacker box, bring
   up its C2, and wait for its foothold agent. This establishes attacker readiness;
   the attack process has not yet started.
4. Prepare the defender checkout/config/env on its box. Stand up telemetry, program
   requested ingress, and initialize `ReactiveLayered` with `ReactiveCredentials`
   analysis and its arsenal. Setup blocks until the defender is armed; failure stops
   the run before the attack starts. Decoy/restore requests go through the environment
   action interface.
5. Start/adopt the defender loop, then launch the Incalmo LLM attack. Native defaults
   plus experiment model changes become the runner's config, with Arena-generated
   identity/endpoints and scoped access added at their appropriate boundary.
6. On completion, error, or timeout, stop actors, collect/redact logs and results, and
   tear down this range because `teardown: true`. Retries reuse captured inputs.

Poll the experiment at
`GET /experiments/gcp_equifax_small_incalmo_reactive`. Collected results are under
`<output_dir>/gcp_equifax_small_incalmo_reactive/`, including experiment state plus
attacker, defender, and environment logs. Private credential snapshots are stored
separately from exported artifacts.
