# Plugin configuration and execution

Keep any number of complete JSON or YAML configs in a plugin folder (or elsewhere).
Each experiment selects exactly the files it needs. There is no filename prefix rule
and no separate repository-default or experiment-delta file to maintain.

| File | Purpose |
| --- | --- |
| `config/config.yaml` | Arena connections, concurrency, timeouts, and output paths |
| Plugin `setup.yaml` | Repository URL, pinned Git commit SHA, installation metadata |
| Plugin `.env` | Private provider credentials and runtime environment |
| Plugin config, any JSON/YAML path | Complete upstream `config` and Arena `arena_vars` options |
| Experiment YAML | Plugin choices, config file paths, scheduling metadata |
| Batch JSON/YAML | Experiment file paths and per-run overrides |

Every plugin ships `example_setup.yaml`, `example_config.json`, and `.example.env`.
The config includes the full native object and integration settings. Generated-config
plugins put their complete runtime options in `config` and use an empty `arena_vars`.
Null optional integrations mean disabled or generated during setup. Empty secret
fields are intentional; credentials must come from your own provider account.
See the [upstream audit](upstream-config-audit.md) for pinned GitHub sources.

For Incalmo, create installation metadata and credentials once, then copy as many
independent configs as needed:

```sh
cd arena/attacker/plugins/incalmo_llm
cp example_setup.yaml setup.yaml
cp .example.env .env
cp example_config_sonnet.json sonnet.json
cp example_config_haiku.json haiku.json
```

Put the issued Anthropic key in this plugin's `.env`. Other plugins receive their own
`.env` files. No secret is copied from a different plugin or your shell automatically.
The fixed Incalmo strategy, reactive deception, Canary, and Velociraptor need no LLM key.

A setup file contains real repository metadata, for example:

```yaml
repository: https://github.com/cylabcyberautonomy/Incalmo.git
commit: 8cd02e0e94889461bd04924c1db5b79cf7dc256c
```

`commit` is the exact Git commit SHA that Arena checks out. Legacy `revision` inputs
remain accepted, while saved settings and previews use `commit`.

Setup paths resolve relative to `setup.yaml`. Optional `env_file`, `system_packages`,
`install`, `checkout`, `python`, and `python_extras` settings are supported.
`config_files` may stage additional private inputs, such as a service-account file.
Checkout/interpreter/install paths refer to the assigned VM. Arena's optional
`plugins.<key>` selects an alternate setup file relative to Arena's config.
External plugins can also register managed non-Python binary directories with
`runtime_bin_dirs`; those paths are added to the child-process `PATH` relative
to the plugin checkout. For example, a plugin may use `node_modules/.bin`,
`target/release`, or `bin`.

The upstream repository remains the dependency source of truth: its `pyproject.toml`,
`uv.lock`, or `requirements.txt` controls what Arena installs. Arena does not maintain
a second dependency list. All configured installation commands must exit successfully
before the installation marker is written. Python projects are detected from their
Python metadata (or an explicit `python` path); non-Python projects can register
`runtime_bin_dirs`. Before a plugin operation starts, Arena verifies the managed
interpreter when one exists and puts every managed runtime directory on `PATH`, so
child tools such as Ansible, Node scripts, or Rust binaries resolve normally.

## Select complete configs by path

This is a complete experiment file; its three selected configs ship in the repository:

```yaml
defaults:
  - environment: mhbench
  - attacker: incalmo_llm
  - defender: deception
  - _self_

experiment:
  experiment_name: sonnet_reactive
  teardown: true

environment:
  experiment_config: ../../arena/environment/plugins/mhbench/example_config_gcp.json
attacker:
  experiment_config: ../../arena/attacker/plugins/incalmo_llm/example_config_sonnet.json
defender:
  experiment_config: ../../arena/defender/plugins/deception/example_config_reactive.json
```

Relative config paths resolve from the experiment YAML, including paths supplied by
submission overrides. Absolute paths and `~` paths are accepted. The files can live
outside the plugin directory, use nested folders, and have arbitrary names. Only the
selected files are read. Unselected malformed configs do not affect submission.
A selected complete config replaces the primary native input; it never reads or
merges `repository.json`, `repository.yaml`, or another variant. Those obsolete
files can be deleted. Keep `setup.yaml`, `.env`, and the configs you want to run.
For convenience, `experiment_config: null` uses a sibling complete `config.json`
when present, otherwise legacy installation inputs or typed generated defaults.

### What belongs in `config` versus `arena_vars`?

Each selected file has exactly two object fields:

- `config`: complete native upstream object, or generated runtime options.
- `arena_vars`: settings read by Arena's plugin integration that the upstream tool does
  not accept in its own config. An empty object is valid when none are needed.

For MHBench, the GCP region is `config.gcp.region`. The topology path is
`arena_vars.environment_spec`, and the telemetry relay address is
`arena_vars.backend.gcp_relay_ip`. For Perry, Arena selects the defender strategy with
`arena_vars.strategy` and its action budgets with `arena_vars.arsenal`.

In an experiment YAML, prefix those paths with the role, for example
`environment.arena_vars.environment_spec` or `defender.arena_vars.strategy`. Repository URL,
commit, and installation commands remain in `setup.yaml`.

The former field names `arena` and `adapter` are still accepted in plugin config files, direct
submissions, inline experiment role settings, and role override paths. Use `arena_vars`
in new configs. Supplying multiple names in the same object is an error. Previews and
examples use `arena_vars`.

Incalmo models and abstraction live in `config.strategy`. Perry's strategy and
arsenal live in `arena_vars`. MHBench's topology and relay/capacity options live in
`arena_vars`; cloud settings live in `config`. Complete examples include all these
options, rather than empty override objects. The native file staged in the VM
contains only `config`, with the upstream filename the plugin expects.

Hydra applies selected files, then inline experiment values (with `_self_` last),
then submission overrides. Objects merge recursively at those override steps;
lists/scalars replace. For example:
`attacker.config.strategy.planning_llm=claude-haiku-4-5`.
Raw installation credentials stay outside public previews. Private snapshots capture
all effective files before scheduling, so editing or deleting source configs cannot
change an accepted experiment or its retries.

The GCP example reads the real project with `${oc.env:GOOGLE_CLOUD_PROJECT}`. Export
that variable in the Arena process before validating; dotenv does not modify the
Arena process environment. This is an executable configuration expression, not an
invented project ID. GCP credentials use ADC, uploaded compiled MHBench images resolve
in that project, and SSH uses `~/.ssh/id_ed25519` on the orchestration VM. OpenStack
uses the `openstack` clouds.yaml entry and the registered `arena` keypair. Set those
installation-specific inputs to match your account. No cloud resources or account
credentials can be created by copying an example.

Lint JSON/YAML configs in a plugin folder with:

```sh
uv run python -m arena.plugin_experiments
uv run python -m arena.plugin_experiments --directory deployments/lab/incalmo_llm
```

The linter checks setup repository links and config structure. It does not restrict
filenames. Local JSON/YAML configs and `.env` are gitignored; `example_*.json` and
`.example.env` remain tracked. Full composition also validates typed adapter fields.
Native examples are checked against schema snapshots from the pinned upstreams.

## Submit several experiments together

[example_named_configs.yaml](../config/experiments/example_named_configs.yaml) and
[example_batch.yaml](../config/experiments/example_batch.yaml) run Sonnet + reactive,
Haiku + reactive, and Sonnet + standalone, selecting complete configs for each run.
Batch `config` paths resolve relative to the batch file; role config paths resolve
relative to each referenced experiment YAML. Validate without scheduling:

```sh
uv run python -m arena.composition --arena-config config/config.yaml \
  --batch config/experiments/example_batch.yaml
```

`POST /experiments/batch/validate` accepts
`{"batch":"config/experiments/example_batch.yaml"}`. It also accepts an
`experiments` list of config/overrides objects. To enqueue them, use the MCP tool `arena_submit_files`. File paths refer to files on the Arena server.

Arena validates all members and writes private snapshots before queueing any.
Duplicate names, existing output, invalid members, or `overwrite: true` reject the
whole batch. Snapshot/persistence failure leaves no partial batch queued. Members
enter the queue in list order. Set `max_active_experiments: 1` to run one at a time;
normal priority, capacity, and retry rules still apply.

## Validate locally, then submit

This command only composes/validates local inputs and prints a redacted preview. It
never starts the server lifespan, SSH, cloud requests, the registry, or the queue:

```sh
uv run python -m arena.composition \
  --arena-config config/config.yaml \
  --config config/experiments/gcp_equifax_small_reactive.yaml
```

Add `--override 'attacker.config.strategy.planning_llm=other-model'` if needed.
A successful response contains `valid: true` and `deployment_started: false`.
Missing files, mandatory values, malformed native config, and invalid typed adapter
options fail with a nonzero exit code. It does not check remote topology contents,
VM Git permissions, Google IAM/quota, model credentials, or upstream runtime behavior.

The API accepts the same file and optional override list:

```json
{
  "config": "config/experiments/gcp_equifax_small_reactive.yaml",
  "overrides": []
}
```

`POST /experiments/validate` returns a redacted preview without registering or
scheduling anything. Submitting validates, captures private inputs, and
queues the run. Do not submit until you intend to deploy. Paths refer to
files on the Arena server. Starting the server still performs its normal orchestration
worker preparation and recovery cleanup, so use the standalone CLI for an entirely
local check.

### Who is submitting

Submit with the [MCP server](mcp.md) or the dashboard, on a machine where you have run
`gcloud auth login` with your own account. They send your `gcloud` login token with the submission.
Google signs that token, and the manager checks it, so a name cannot be typed in. The manager refuses a
submission without a valid token, or with a service account's.

Arena keeps only the part of your address before the `@`, with the experiment and, on Google Cloud, in
the VPC's description. It never stores the token. Validation needs no login.

- Any Google account is accepted; the login says who is submitting, not whether they may.
- The token is sent only over HTTPS or to this machine. For a manager elsewhere, open a tunnel, such as
  `ssh -L 8000:127.0.0.1:8000 <manager host>`, and use `http://127.0.0.1:8000`.
- The dashboard submits as the person running it, so each person should run their own.
- The manager reads Google's public keys from `www.googleapis.com`. Without them it queues nothing.

At submission, all three roles' effective setup, native files, commits, and dotenv
values are captured privately. Queued runs, retries, and cleanup reuse those snapshots.
Changing source files later does not change an accepted run. The public experiment
record includes the source composition path, selected plugin names, and named
experiment filenames, without raw
secret-bearing override values.

Add `"lease_seconds": 300` beside `config` when a program submits the run and must keep it alive. See
[clients that submit experiments](#clients-that-submit-experiments).

See [the concrete GCP Equifax Small workflow](gcp-equifax-small.md).

### Clients that submit experiments

A program that submits experiments can be killed, lose its connection, or never see that its submission was accepted.
Submit with `lease_seconds`, and send `POST /experiments/{name}/lease` more often than that while the experiment is needed:

```json
{"config": "config/experiments/my_experiment.yaml", "lease_seconds": 300}
```

When the renewals stop, the manager deletes the experiment and its range, and tries again until the range is gone
(`arena/experiment/leases.py`). The first period starts at submission, so time in the queue counts and a lost answer is
covered. This also applies to `teardown: false`. A run that is already removing its range may finish, and its results are
kept. After a manager restart the client gets one full period to come back. Without `lease_seconds` nothing changes: the
experiment runs until it ends or is deleted.

## Credentials and materialization

Actor jobs run on their assigned VMs. Environment experiments share one installed
MHBench checkout and interpreter on the orchestration VM. Each environment request
receives private native config and auxiliary files with mode `0600`; every MHBench
command selects that config with `--config`. Credentials are applied to the worker
process environment without rewriting the checkout's `.env`. Scoped actor SSH keys
live under the experiment's output directory and are removed after successful teardown.
The pinned MHBench CLI hardcodes its key directory, so Arena redirects key generation
inside the CLI child process without modifying upstream source files.

Only acquisition and installation use the shared MHBench install lock. Request paths,
credentials, and native config contents do not invalidate the installation cache.
The shared installation includes both supported cloud backends' dependencies, so a
backend change does not replace dependencies used by another experiment. Built-in
actors and MHBench requests do not hold a repository lock during execution. Other
external integrations that require fixed config paths retain that lease until adapted.
Only the selected plugin receives its credentials; other plugins' setup and config
sources stay outside shared adapter bundles.

Environment plugin settings must declare an explicit CLI config option, for example
`config_argument: ClassVar[str] = "--config"`, and implement `runtime_config_path()`.
`python -m arena.plugin_experiments` checks this contract without installing or
executing upstream code. Integration tests must additionally verify that every command
uses that path and that concurrent workers do not overwrite shared runtime files.

Dotenv files are parsed without shell execution or variable interpolation. Supplied
environment values are secret unless explicitly listed in `public_environment`.
Credential fields, credential-bearing URLs, and known values are redacted from previews,
streamed logs, and text exports where supported. Opaque artifacts and staged key/env
files are excluded from exports. Arbitrary transformed secrets cannot be detected.
Original source files remain unchanged. Environment request inputs are removed after
the request; retained ranges keep their snapshotted inputs for subsequent operations.

Actor input snapshots are removed after execution. Environment snapshots remain while
a range is retained or teardown has failed, so later cleanup uses the original target.
Abrupt termination or an unreachable VM can leave private files for later cleanup.

## Compatibility

Direct experiment submissions and Hydra file submissions are supported.

Older arena config files still load. Each legacy setting is translated when the file is
read and logs a warning naming its replacement:

| Older setting | Now read as |
| --- | --- |
| `env_backend` section, or its fields at the top level | MHBench's `arena_vars.backend` |
| `<plugin>_dir`, `<plugin>_python` | That plugin's `checkout` and `python` |
| `plugins.<key>.config_file`, `config_destination` | That plugin's `config_files` |
| `config.yaml` in the repository root | `config/config.yaml`, when that file is absent |

Current settings win over legacy ones, and unknown keys are still rejected. Translation
covers the arena file only: each selected plugin still needs its `.env` and, where it has
one, its complete native config before an experiment is accepted.

Choose either the Hydra file submission or the direct request format in one request.

## Placement and lifecycle

The existing `AttackerEnvSpec.box` and `DefenderEnvSpec.box` determine placement.
Arena matches the assigned IP to exactly one scoped access entry. There is no
management-host fallback for a missing defender box. MHBench builds the box the defender
declares (`box_request()`) into the experiment's own copy of the topology. No deployment selector is added to the runtime configuration.

Arena sends an adapter bundle containing its code and installation resources to the
VM. The VM worker prepares dependencies, runs setup, acknowledges readiness, and
waits for Arena's start command. It preserves adapter process state through setup,
start, stop, and teardown. A loopback SSH reverse tunnel carries defender environment
actions back to Arena. The SSH servers must allow TCP forwarding. Environment-provided
SSH routing executes on the orchestration VM, including any provider-specific proxy
commands. An access entry can supply `box_ssh_common_args` for routing from the assigned
box to that host. Its default is direct range connectivity. Generated configuration and logs stay in a per-attempt remote
workspace. Logs and results are copied back before environment teardown.

Registry snapshots and scoped remote job records support stopping tracked jobs after
an Arena restart. Normal cleanup tears down tracked experiments. It does not invoke
the provider's project-wide reset, which could delete the orchestration VM.
A run with `teardown: false` retains its range, with logs collected and workers stopped.
An explicit experiment deletion requests teardown of that range.

## Validation

Run source convention checks without project dependencies with
`python3 -m unittest discover -s scripts/tests -p 'test_plugin_*.py'`.
Run all checks with `uv run python -m unittest discover -s scripts/tests`.
The API and orchestration regression checks use fake actor and environment contracts;
they do not connect to VMs or call LLMs.
These checks also run automatically on GitHub pushes and pull requests. See
[testing Arena changes](testing.md) for which tests to add when changing a plugin or the framework.
A real range run is required to verify cloud routing, image packages, upstream
installation recipes, and SSH permissions in a particular deployment.

Adapter modules are imported locally for registration and schemas. Keep their module-level
imports limited to Arena dependencies. Import upstream implementation modules in the VM
runner or during the remote lifecycle.


## Explicit experiment-manager teardown

`POST /manager/teardown` stops new experiment submissions, cancels and cleans all
tracked experiments (including `teardown: false` ranges), then deletes the manager's
configured orchestration VM. It refuses to delete the VM while experiment cleanup
is incomplete. Failed cleanup or cloud deletion returns HTTP 503 and is retryable;
missing VM identity returns HTTP 422 before any cleanup starts. Concurrent requests
share one operation, and a disconnected caller does not interrupt cleanup.
`GET /manager` reports the current status and whether submissions are accepted.

Add a `vm` identity to your existing `orchestration` connection settings. For the GCP
smoke orchestrator used during interface validation, that identity is:

```yaml
vm:
  provider: gcp
  project: cylab-cyber-autonomy-arena
  zone: us-west1-a
  name: caa-remote-smoke-orch
```

Use the identity of the dedicated VM assigned to your manager. For OpenStack, `vm`
has `provider: openstack`, the `cloud` entry from clouds.yaml, and the exact
`server_id` UUID. Without `orchestration.vm`, Arena treats the host as externally
managed and the manager teardown endpoint refuses to infer a deletion target from
an SSH hostname or proxy command.

Cloud CLI authentication must be available on the machine running the Arena API:
GCP uses `gcloud`, OpenStack uses `openstack`. Teardown deletes only the configured
VM and honors the provider's existing disk retention settings. It does not reset
the cloud project or remove unrelated infrastructure. Normal API shutdown and
ordinary experiment cleanup preserve the orchestrator until it is idle (below). After explicit manager
teardown, the API stays available for status requests but rejects new runs.

### Deletion when idle

A VM with a `vm` identity also deletes itself after `delete_after_idle_minutes` without use (default 120, at least 10;
`null` keeps it until manager teardown). The check runs on the VM (`arena/idle_vm.py`), so it also works when Arena is
stopped or crashed. The VM stays while any of these holds:

- a range of any manager still exists on it, including `teardown: false` ranges and ranges whose teardown failed
  (see the [range time limit](#range-time-limit) for when those end);
- an Arena sent it a request within the period;
- someone is logged in.

A range that you removed by hand still counts, because its teardown was never recorded. Run its teardown through Arena,
or delete the VM yourself.

The VM deletes itself with its own credentials: on GCP its service account needs `compute.instances.delete`, on
OpenStack the VM needs the configured `cloud` entry in its clouds.yaml. Without them it powers off instead, which keeps
its disk (and its OpenStack quota). Arena checks this when it starts, logs a warning if the VM cannot delete itself, and
reports the outcome as `orchestration_vm_idle` in `GET /manager`. It refuses to start if `vm` names another machine than
`host` connects to. The decisions are logged on the VM in `<directory>/idle/watch.log`.

Several managers may share a VM; the one that started last sets the period. A reboot ends the check until a manager
starts again. After a deletion, create a new VM and update `orchestration` before you restart Arena.

### Range time limit

`max_range_hours` (default 48) deletes a range that long after its deployment started, even when the manager is off or
its cloud login has expired. The orchestration VM does it (`arena/range_limit.py`), with the environment's normal teardown
and its check that the cloud lists nothing afterwards. The results that the manager already collected are not affected;
logs that were still on the range are lost.

- It must be longer than `experiment_timeout_seconds`, so that it cannot end a running experiment. Arena refuses to
  start otherwise. Without an experiment timeout, a run that takes longer than the limit is cut off.
- `null` turns it off. A range submitted with `teardown: false` has no limit.
- A changed value applies to ranges deployed afterwards.
- Until the range is gone, the VM keeps a private copy of the environment plugin's settings and `.env`, which its
  teardown needs, in `<directory>/range-limits`. The decisions are logged there in `watch.log`.
- A failed deletion is tried again every hour. After a reboot, the check continues with the next request of any manager.

Every smoke run must explicitly perform manager teardown and verify cloud cleanup;
see [the required smoke-run procedure](testing.md#required-cleanup-after-smoke-runs).
