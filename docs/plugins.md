# Rules for every plugin

Every swappable system is a plugin. This page holds the rules shared by all three types. To write one step by
step, use the [tutorial](first-plugin.md). For what each type must implement, see [attackers](attackers.md),
[defenders](defenders.md) and [environments](environments.md).

## The shape of a plugin

Create a package under the system's `plugins/` directory. Put its entry point in `plugin.py` and import
the plugin class from the package's `__init__.py`. Include `config.py` exposing a
`Settings` model and a complete `example_config.json` with `config` and `arena_vars` objects.
Also ship `example_setup.yaml` and `.example.env`. Installation metadata belongs in setup;
the config's native object keeps the upstream schema. Declare `required_config_files`,
including an empty set when the adapter generates configuration.
Inherit `PluginRunConfig` for typed runtime options. `adapter_defaults` contains only
integration options; map native aliases with `runtime_config_paths` instead of giving
them independent defaults. Hydra discovers plugin choices through the public registries.
Start the plugin class with a docstring. Its first line, up to 100 characters, describes the plugin on the
[system map](system-map.md) and this site, which are rebuilt after every merge to `master`.
The class subclasses the system's base and passes a `config_type`:

```python
class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    """One line that describes the plugin on the system map."""

    type: Literal["my_attacker"]
    # ... pydantic config fields ...
```

The `config_type` registers the class in that base's registry. At startup, the system imports each
package and its `__init__.py` imports the entry point. The test suite enforces the filename convention.
The regression suite clones a local fixture for each repository integration and checks
that all config files and `.env` exist before installation, including cached preparation.
Add each plugin to the [upstream audit manifest](../scripts/tests/fixtures/upstream/sources.json),
including source revisions and provider variables. For static native configs, include a
schema snapshot from the reviewed upstream model. For generated configs, document the
upstream generator/API and test the adapter's translation.
Complete variants can use any JSON/YAML filename. A role's `experiment_config` selects
a path relative to the experiment YAML (or an absolute path). No separate repository
configuration is required; selecting a variant does not read other variants.
Every setup and setup example must include its repository URL, including plugins
that generate config or install through an SDK. Arena-native plugins link to Arena.
The common linter checks those links offline, while the source audit checks upstream
contents. Installer code must honor the configured repository/commit.
Run the layout check on its own with `python3 scripts/tests/test_plugin_layout.py`.

## How each type is selected

| System       | Selection shape in the experiment spec |
|--------------|----------------------------------------|
| environment  | `{"environment_plugin": "...", "environment_spec": "..."}` (explicit; `environment_plugin` must name a registered plugin) |
| attacker     | `"attacker_plugin": "..."` + `"attacker_spec": <inline dict \| path to a JSON/YAML file>` |
| defender     | `"defender": {"type": "...", ...}` |

The attacker's pair form is deliberate: the plugin and its spec are separate, and the spec may be inline
for quick runs or a file for anything substantial. The environment uses an explicit `{plugin, spec}`;
the defender uses the embedded `{type, ...}`.

## The two invariants every plugin must respect

These are the load-bearing rules (full rationale in [security-model.md](security-model.md)):

1. **Scoped credentials.** The environment issues a separate credential per system (attacker key → its foothold
   only; defender key → its box + victims only). A plugin gets its key from the injected `SetupAccess`
   and must **never** read the broad management key off disk.
2. **Run spec vs setup access.** The environment produces, per system, a run spec (objective +
   identity/inventory — the runtime info the agent acts on) and a `SetupAccess` (keys + routing — the
   setup-time info the plugin uses to stand the system up). The split is by purpose (runtime vs setup):
   credentials and routes live in `SetupAccess` because that's where setup needs them, not because they're
   kept from the agent.

A consequence worth internalizing: a non-environment plugin should be **backend-agnostic**. It consumes
the neutral spec + scoped access and, where it needs to act on the cloud (restore a host, open a port),
expresses intent that the environment executes — it does not branch on the backend or parse a specific
topology format.

## Plugin-design conventions

- **Each plugin is self-contained.** Shared machinery used by *all* plugins of a type goes on the base
  class; machinery used by a *subset* is **copied into each** plugin rather than put on the base (which
  would foist it on plugins that don't use it) or shared via a cross-plugin helper module. The one
  unavoidable exception is code shared by standalone *runner scripts* (which can't inherit a base) — that
  stays a module and is labelled as such.
- **Write every step.** A plugin that lacks a required step is refused, with the reason, when an experiment selects it. When a step has nothing to do, write it
  with a docstring that says why. A step that fails must raise: the arena finishes the cleanup and marks the run as not
  certified (see [lifecycle.md](lifecycle.md#what-a-finished-run-guarantees)).
- **Do not report your own result.** Whether the attacker met its objective is `outcome` in `experiment_result.json`.
  Only the environment's `judge_objective()` can set it, only by naming files that `collect()` brought back, and it is
  `unknown` otherwise. A plugin that keeps such a value for itself starts it at `None`, never at `True` or `False`.
- **Check every download.** Pin the version and compare the file with the checksum its publisher lists. In Python, use
  `verified_download()` or `install_uv()` from `arena/tooling.py`; in a shell script, use `sha256sum -c` or
  `sha512sum -c`; in Ansible, give `get_url` a `checksum:`. Never pipe a download into a shell.
- **A plugin declares its box.** `box_request()` is required of attackers and defenders. It states the vCPUs and RAM
  the plugin needs, and the disk (optional for an attacker, whose machine otherwise keeps its image's size). The
  environment builds both, and no defender box for an experiment without a defender.
- **Declare only what you use.** A defender opens exactly the box ports it needs via `box_ingress()`
  (`{}` opens nothing); an environment opens exactly those.

## Clients that submit experiments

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

## Dashboard form fields

`ui_schema()` returns the plugin's dashboard form. Each entry in `fields` has one of these types:

| `field_type` | Renders as | Value in config |
|---|---|---|
| `flat_checkboxes` | Checkbox list | Single string (one checked item) or list (multiple) |
| `grouped_checkboxes` | Grouped checkbox list with per-group select-all | Same as above |
| `text_with_suggestions` | Text input with datalist | String |
| `key_value_pairs` | Repeating key/value rows | `dict[str, int]` |
| `json` | Free-text input, parsed as JSON | Any JSON value |

Setting `cartesian_product: True` in the schema causes the dashboard to generate one config per combination of all selected checkbox values across all checkbox fields. Useful for sweeping attacker LLM × abstraction level combinations.

## Verify the layout

Run the lint-style checks from the repository root:

```sh
python3 -m unittest discover -s scripts/tests -p 'test_plugin_*.py'
```

## Public plugin registry

Import `AttackerPlugin`, `DefenderPlugin`, or `EnvironmentPlugin` from
`arena.attacker`, `arena.defender`, or `arena.environment`.
Use `get_plugin(name)` for lookup. Unknown names return `None`.
Use `registered_plugins()` for a dictionary snapshot in registration order.
Changing the snapshot leaves the registry intact. Subclassing with `config_type` registers plugins.

`scripts/tests/test_plugin_boundaries.py` checks source imports and registry access.
Registry storage is confined to the three plugin bases. Code outside a system's plugin
infrastructure uses its public exports.

## Remote lifecycle

Framework lifecycle wrappers dispatch setup, start, stop, and log collection to the
assigned box. Installation settings describe VM paths and source acquisition.
Runtime fields are inherited from the plugin's `config.RunConfig` model. Environment
calls execute on the orchestration VM through the same adapter bundle protocol.
See [configuration and remote execution](configuration.md) for the contract.
