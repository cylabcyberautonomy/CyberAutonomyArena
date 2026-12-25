# Build an Arena plugin

An experiment selects an environment and an attacker, and may select a defender. A plugin is the adapter between the Arena's experiment lifecycle and one implementation of one of those systems. The Arena decides *when* to provision, arm, start, stop, collect, and tear down; a plugin decides *how* its system performs its part.

| You want to… | Start with | Your implementation owns |
| --- | --- | --- |
| Run a new attacking agent | [Attacker contract](attacker.md) | Machine size, foothold setup, launch, shutdown, and its own logs |
| Run a new defense | [Defender contract](defender.md) | Machine size, arming, reactive loop, ingress needs, and its own logs |
| Deploy a different range | [Environment contract](environment.md) | Machines, identities, scoped access, evidence collection, and teardown |

Read the [system map](../understand/architecture.md) to see where each plugin runs. Then [trace the diagnostic defender](first-plugin.md) to see a real implementation. To write a plugin of your own from an empty folder, follow the [tutorial](../first-plugin.md), whose code the tests run.

## What a plugin package contains

A plugin is a folder under `arena/<type>/plugins/`. The tests require these files:

| File | Purpose |
| --- | --- |
| `plugin.py` | The plugin class |
| `__init__.py` | Imports the class, which registers it |
| `config.py` | `RunConfig` for the options of a run and `Settings` for installation |
| `example_setup.yaml` | The repository and commit to install |
| `example_config.json` | A complete configuration, with `config` and `arena_vars` |
| `.example.env` | The credentials that the plugin needs, without values |

There is no global list of plugins to edit. The class registers itself through its `config_type`, and the first line of its docstring, up to 100 characters, becomes its description on the system map and in the [catalog](catalog.md).

## Rules for all three types

- **Write every required method.** A plugin that lacks one is refused, with the reason, when an experiment selects it. When a step has nothing to do, write the method anyway, with a docstring that says why.
- **Fail loudly.** A step that fails must raise an error. The Arena then finishes the cleanup and does not certify the run.
- **Leave the Arena's own methods alone.** It refuses a plugin that overrides a `run_…` wrapper.
- **Use only the access you are given.** Keys and routes arrive in `SetupAccess`. Never read the environment's management key from disk.
- **Stay independent of the backend.** Attackers and defenders use the neutral specifications, and ask the environment for changes instead of calling the cloud.

[Conventions](conventions.md) has the detailed rules for the class, its configuration files and its dashboard form. See [Test a plugin](testing.md) before using yours in an experiment.
