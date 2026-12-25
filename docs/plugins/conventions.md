# Conventions for every plugin

These rules apply to all three types. The [overview](index.md) lists the files that a package contains, and the [tutorial](../first-plugin.md) writes one step by step.

## The plugin class

The class subclasses its type's base and passes a `config_type`, which registers it:

```python
class MyAttacker(AttackerPlugin, config_type="my_attacker"):
    """One line that describes the plugin on the system map."""

    type: Literal["my_attacker"]
    # ... pydantic config fields ...
```

At startup, the Arena imports each package, and the package's `__init__.py` imports the class from `plugin.py`.

- **Declare a method for every step.** When a step has nothing to do, say why in its docstring. A step that fails must raise.
- **Keep the plugin self-contained.** Code that every plugin of a type needs belongs on the base class. Code that only some need is copied into each of them, not shared through a helper module. The exception is code shared by standalone runner scripts, which cannot inherit from a base.
- **Stay independent of the backend.** An attacker or defender does not check which cloud it is on or read a topology file. It uses the specification and the access that it is given.
- **Ask only for what you use.** A defender gets exactly the ports that `box_ingress()` names.
- **Do not report your own result.** Whether the attacker met its objective is `outcome` in `experiment_result.json`. Only the environment's [`judge_objective()`](environment.md#judging-the-objective) can set it. A plugin that keeps such a value for itself starts it at `None`, never at `True` or `False`.
- **Check every download.** Pin the version and compare the file with the checksum that its publisher lists. In Python, use `verified_download()` or `install_uv()` from `arena/tooling.py`. In a shell script, use `sha256sum -c` or `sha512sum -c`. In Ansible, give `get_url` a `checksum:`. Never pipe a download into a shell.

## Configuration files

- `config.py` has a `RunConfig`, which inherits `PluginRunConfig` and holds the options of a run, and a `Settings` model for installation.
- `example_config.json` is complete. Its `config` object keeps the upstream tool's own schema, and `arena_vars` holds the options that only the Arena's integration reads.
- Declare `required_config_files`. Use an empty set when the plugin generates its configuration.
- `adapter_defaults` contains only integration options. Map the tool's own names with `runtime_config_paths` instead of giving them separate defaults.
- `setup.yaml` and its example always include the repository URL, even if the plugin generates its config or installs through an SDK. Plugins that are part of the Arena link to the Arena. The installer must use the repository and commit that are configured.
- A complete variant can have any JSON or YAML filename. The experiment selects it with `experiment_config`, and other variants are not read.

The [configuration reference](../configuration.md) has the full contract, including how a plugin runs on its own machine.

## The upstream audit

Add each plugin to the [audit manifest](../../scripts/tests/fixtures/upstream/sources.json), with its source revisions and provider variables. If the tool has its own config format, include a snapshot of the schema from the version that you reviewed. If the plugin generates the config, document the upstream API and test the translation. The [upstream audit](../upstream-config-audit.md) records what was checked.

## Dashboard form fields

`ui_schema()` returns the plugin's form for the [dashboard](../run/dashboard.md). Each entry in `fields` has one of these types:

| `field_type` | Appears as | Value in the config |
| --- | --- | --- |
| `flat_checkboxes` | Checkbox list | One string if one is checked, otherwise a list |
| `grouped_checkboxes` | Checkbox list with a "select all" for each group | Same as above |
| `text_with_suggestions` | Text input with suggestions | String |
| `key_value_pairs` | Repeating key and value rows | `dict[str, int]` |
| `json` | Text input, read as JSON | Any JSON value |

With `cartesian_product: True` in the schema, the dashboard makes one config for each combination of the checked values. Use it to compare several models at several settings, for example.

## Looking up plugins from other code

Import `AttackerPlugin`, `DefenderPlugin` or `EnvironmentPlugin` from `arena.attacker`, `arena.defender` or `arena.environment`.

- `get_plugin(name)` returns the class, or `None` for an unknown name. It raises, with the reason, for a plugin that breaks the contract.
- `refused_plugins()` lists those plugins.
- `registered_plugins()` returns a copy of the registry, in registration order.

`scripts/tests/test_plugin_boundaries.py` checks that code outside a type's own plugin infrastructure uses only these.
