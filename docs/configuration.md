# Plugin configuration and execution

Arena runs on the user's computer. A configured Linux orchestration VM runs the
environment implementation. Each attacker or defender adapter runs its entire
lifecycle on the box assigned by that environment. Upstream repositories and
virtual environments are created on those VMs.

## Configuration ownership

Every plugin package exposes these files.

- `config.py` defines `RunConfig` for experiment settings and `Settings` for VM installation settings.
- `example_config.json` is an example of the user-authored runtime configuration.
- `config.json` is the optional local default runtime configuration and is ignored by Git.

For Incalmo LLM, copy `example_config.json` to `config.json` and set
`planning_llm`, `execution_llm`, and `abstraction`. The plugin class inherits
its runtime fields from `RunConfig` and translates them into the upstream tool's format.

Select plugins and configuration files in the experiment submission.

```json
{
  "experiment_name": "example",
  "environment": {
    "environment_plugin": "mhbench",
    "environment_spec": "environments/instrumented/equifax_small_instrumented.json"
  },
  "attacker_plugin": "incalmo_llm",
  "attacker_config": "arena/attacker/plugins/incalmo_llm/config.json",
  "defender_plugin": "llm_soc",
  "defender_config": "arena/defender/plugins/llm_soc/config.json"
}
```

Omitting a configuration path selects `config.json` beside that plugin's implementation.
File contents are validated and captured at submission. Future edits affect future
submissions. Legacy `attacker_spec` submissions and embedded `defender` objects remain
accepted for existing callers and the dashboard's form submissions.

The environment topology path refers to the environment repository on the
orchestration VM. The dashboard discovers these paths through `/environment-specs`.

## VM installation settings

Every environment, attacker, and defender settings model accepts `config_file` and
`env_file` as paths on the machine running Arena. `config_file` is the upstream
repository's complete configuration, separate from Arena's `attacker_config` or
`defender_config` runtime settings. `config_destination` selects its relative destination
inside the remote checkout: `config/config.json` by default, or `config/config.yaml`
for MHBench. Use `config_files` to map additional repository-relative destinations
to local source files. Native adapters can set `config_directory` to their tool's
configuration root; otherwise their managed plugin directory is used.

```yaml
plugins:
  mhbench:
    repository: https://github.com/cylabcyberautonomy/MHBench.git
    revision: <commit-sha>
    config_file: ~/.config/arena/mhbench-gcp.yaml
    env_file: ~/.config/arena/mhbench.env
  incalmo_strategy:
    repository: https://github.com/cylabcyberautonomy/Incalmo.git
    revision: <commit-sha>
    config_file: ~/.config/arena/incalmo-config.json
    env_file: ~/.config/arena/incalmo.env
  deception:
    repository: https://github.com/cylabcyberautonomy/Perry.git
    revision: <commit-sha>
    config_file: ~/.config/arena/perry-config.json
    env_file: ~/.config/arena/perry.env
```

Arena forwards these inputs only to the selected plugin's VM. Config files are copied
after cloning and before installation/setup, on every preparation, even when dependencies
are cached. The env file is also materialized as the repository's `.env`, with inline
`environment` overrides applied. Actor inputs are snapshotted at submission, so later
local edits do not change queued runs.

Staged files use owner-only permissions and remain outside adapter bundles and exported
results. Credential fields and URL passwords participate in log redaction; ordinary configuration values remain readable. Cleanup removes injected files and
restores pre-existing repository files and permissions. A per-checkout lease prevents
concurrent workers from replacing or cleaning up one another's configuration. Abrupt VM
termination can require recovery of staged files; normal failure and stop paths perform
the same cleanup. Paths inside forwarded configuration files must refer to the remote VM.

`config/config.yaml` configures the orchestration connection and plugin installation.

```yaml
orchestration:
  host: orchestration.example.com
  user: root
  ssh_key: ~/.ssh/arena_orchestration
  directory: /opt/arena
arena_host_ip: 10.0.0.1
plugins:
  mhbench:
    checkout: /opt/MHBench
  incalmo_llm:
    repository: https://github.com/your-organization/Incalmo.git
    revision: <commit-sha>
    env_file: ~/.config/arena/incalmo.env
    environment:
      LOG_LEVEL: INFO
    public_environment: [LOG_LEVEL]
```

An external integration accepts `repository` and `revision` for acquisition on its VM,
or `checkout` for an existing VM checkout. The default managed location is
`/opt/arena/plugins/<plugin-key>/src`. Each VM needs access to its upstream sources
and dependency registries, or a prepared image with the required installation.
Private repositories require a credential helper or deploy key configured on that VM.
General-purpose laptop Git credentials are never forwarded by Arena.

Python defaults to the checkout's `.venv/bin/python`. An explicit `python` path
also refers to that VM. Sources with `uv.lock` use `uv sync --locked --no-dev`.
Sources with `requirements.txt` get a dedicated venv. Other projects can declare
`install` as lists of command arguments, executed with the checkout as the working
directory. `system_packages` declares apt package names. Installation is serialized,
and a completion marker is written only after successful installation. Revisions
that conflict with an existing checkout cause an error instead of modifying it.

Arena adapter bundles use uv-managed Python 3.12, independently of the image's system
Python and the selected upstream plugin interpreter.

Supported bootstrap hosts are Linux VMs with SSH and a writable installation directory.
Missing bootstrap tools are installed through apt when connected as root. Non-root
accounts need those tools already available. Cloud credentials and MHBench backend
configuration live on the orchestration VM. Optional cloud Python dependencies are
installed there through Arena's `environment` extra.

Only the selected plugin's installation settings and scoped access are sent to its
box. `env_file` identifies a local dotenv file. Paths resolve from Arena's working
directory, with `~` expanded. Arena snapshots attacker and defender environment
inputs when an experiment is submitted, in private files outside experiment
artifacts, then forwards them to the assigned VM over SSH. Changing the original
file does not change a queued experiment. Only the selected plugin receives its
environment values. The orchestration plugin can also use `env_file`.

For example, `~/.config/arena/incalmo.env` can contain

```dotenv
ANTHROPIC_API_KEY=your-plugin-scoped-key
```

Precedence is inline `environment`, then the supplied `env_file`, then an external
repository's existing `.env`, then inherited VM variables. Dotenv values are parsed
as data with shell execution and variable interpolation disabled. Arena passes the
merged environment to plugin processes, including adapters that launch through SSH.
Repositories that explicitly override process variables from their own `.env` need
their loader adjusted to honor process variables. Arena preserves that original file.

The layout lint check requires all three files and a JSON object in each example.

All supplied environment values are treated as secret unless their variable names
appear in `public_environment`. Use that list only for public settings such as
`LOG_LEVEL`. Known secret values, common encodings, and detected credential fields
are redacted from streamed logs and exported text artifacts. Short secret values
can also redact matching ordinary text. Redaction cannot detect arbitrary transformed
or unknown credentials. Raw plugin output can exist temporarily in private VM files
while the process runs; Arena scrubs text output at completion.

Staged dotenv files, generated secret files tracked by adapters, scoped key copies,
and local environment snapshots are removed on normal completion, failure, or stop.
Original source files and repository `.env` files are preserved. Cleanup requires
VM access; an unreachable or forcibly terminated VM requires cleanup when access
returns. Secret files and opaque binary or compressed artifacts are excluded from
exports. Opaque originals remain on the VM because format-aware redaction is not
implemented. Abrupt host termination can also leave private local snapshots, which
must be removed from `<output_dir>/.credentials` when no experiment needs them.

The `llm_soc_box` variant shares `llm_soc` settings. Legacy flat checkout and interpreter
keys remain accepted, with explicit nested values taking precedence. Those paths now
refer to the assigned VM. Existing local checkout paths need migration.

## Placement and lifecycle

The existing `AttackerEnvSpec.box` and `DefenderEnvSpec.box` determine placement.
Arena matches the assigned IP to exactly one scoped access entry. There is no
management-host fallback for a missing defender box. MHBench checks required boxes
before provisioning. No deployment selector is added to the runtime configuration.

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

GitHub Actions runs the offline regression suite on pushes and pull requests. See
[testing Arena changes](testing.md) for coverage and local commands.
The [live remote validator](live-remote-validation.md) checks a real defended run, including
execution-host evidence, readiness ordering, collected artifacts, and teardown.
A real range run is required to verify cloud routing, image packages, upstream
installation recipes, and SSH permissions in a particular deployment.

Adapter modules are imported locally for registration and schemas. Keep their module-level
imports limited to Arena dependencies. Import upstream implementation modules in the VM
runner or during the remote lifecycle.
