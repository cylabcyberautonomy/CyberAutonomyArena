# Work on the Arena

This manual teaches a coding agent, or a person, enough to change the Arena correctly. Read this page, then the one section for your task. Every claim here comes from the code. If the two disagree, trust the code and fix the page.

## The system in one minute

An **experiment** pairs three plugins on a real network:

| Plugin | Job | Runs on |
| --- | --- | --- |
| **Environment** | Builds the network, gives each side its own key, collects the hosts' logs, deletes everything | The orchestration VM |
| **Attacker** | Attacks from one machine inside the network, the *foothold* | The foothold |
| **Defender** (optional) | Detects and responds, from a machine of its own, the *defender box* | The defender box |

The **Manager** is the Arena itself. It queues experiments and calls each plugin's methods in a fixed order. It copies a plugin's code to the machine in the last column and calls the methods there.

The Manager never contains code for one particular plugin, and a plugin never changes the Manager. So most contributions touch one folder.

## Find your section

| Your task | Read | You will change |
| --- | --- | --- |
| Add or fix an attacker | [Attacker plugin](../plugins/attacker.md) | `arena/attacker/plugins/<name>/` |
| Add or fix a defender | [Defender plugin](../plugins/defender.md) | `arena/defender/plugins/<name>/` |
| Support another cloud or range | [Environment plugin](../plugins/environment.md) | `arena/environment/plugins/<name>/` |
| Change queueing, limits, retries or cleanup | [Arena scheduling](scheduling.md) | `arena/experiment/` |
| Change who can reach what, or review a plugin for it | [Isolation guarantees](isolation.md) | `arena/experiment/guarantees.py`, or the environment plugin |

For a new network layout you need no plugin. Add a topology to [MHBench](https://github.com/cylabcyberautonomy/MHBench).

## Where things are

| Path | What it holds |
| --- | --- |
| `arena/<role>/plugins/base.py` | The base class: every method you can write, and what it must do |
| `arena/<role>/plugins/<name>/` | One plugin |
| `arena/attacker/env_spec.py`, `arena/defender/env_spec.py` | What a plugin is told about the network, and its SSH access |
| `arena/plugin_contract.py` | Refuses a plugin that is incomplete |
| `arena/plugin_config.py` | Base classes for a plugin's options and installation |
| `arena/remote_agents.py`, `arena/remote_worker.py` | Copy an attacker or defender to its VM, and call it there |
| `arena/environment/remote.py` | Calls the environment plugin on the orchestration VM |
| `arena/experiment/execution.py` | One attempt, from first check to last. Read it top to bottom |
| `arena/experiment/cleanup.py` | Logs, teardown and retries |
| `arena/experiment/guarantees.py` | What a run must prove before it is called valid |
| `arena/config.py` | Every Manager setting and its default |
| `scripts/tests/` | The offline tests |

## Rules for every plugin

1. **Write every required method.** If a step has nothing to do, write it anyway, with a docstring that says why.
2. **Raise when a step fails.** Never use `except: pass` or `|| true`. Say what went wrong and how to fix it.
3. **Return from `setup()` only when you are ready.** The Arena believes you.
4. **Use only the access you are given.** Never look for the management key, read a topology file, or check which cloud you are on.
5. **Clean up what you start,** also when a step stopped halfway.
6. **Do not claim a result that you did not observe.** Start an unknown outcome at `None`.
7. **Keep the plugin in its own folder.** Copy code that only some plugins need. Put code that all of them need on the base class.
8. **Pin and check every download.** Use `verified_download()` or `install_uv()` from `arena/tooling.py`.
9. **Do not override a `run_…` method.** Those belong to the Arena.

The Arena or a test enforces 1, 8 and 9, and parts of 2 and 6. Reviewers check the rest.

## The files of a plugin

| File | Contents |
| --- | --- |
| `plugin.py` | The class. Its docstring's first line, up to 100 characters, is its public description |
| `__init__.py` | `from .plugin import MyPlugin`. This import registers the class |
| `config.py` | `RunConfig`, the options of one run, and `Settings`, how to install it |
| `example_config.json` | `{"config": {...}, "arena_vars": {}}` with every option |
| `example_setup.yaml` | The repository, and the exact commit if it wraps another project |
| `.example.env` | The names of the credentials, without values |

There is no list of plugins to edit. The class registers under its `config_type`, and an experiment selects it by that name.

If your plugin wraps another project, make `Settings` inherit `ExternalCodeSettings`. The Arena then clones that commit and installs it before it calls `setup()`. Otherwise inherit `PluginSettings` and set `required_config_files = frozenset()`. The [configuration reference](../configuration.md) covers projects that bring their own config files.

`ui_schema()` describes the plugin's form on the dashboard. The field types are in [`arena/ui_schema.py`](../../arena/ui_schema.py).

## Work in this order

1. **Set up:** `uv sync --locked --extra mcp`
2. **Read** your section, then the smallest plugin that it names.
3. **Copy** the example from your section. The tests run that code, so it works as written.
4. **Register the source.** Add `<role>/<name>` to `scripts/tests/fixtures/upstream/sources.json`. Use the `canary` group if you wrap no other project.
5. **Write** `scripts/tests/test_<name>.py`. Make installation fail in it, and check that `setup()` raises.
6. **Run the checks** below until they pass.
7. **Run it once on real machines,** if you have access. Otherwise say in the pull request that nobody has.

```bash
uv run --no-sync python -m arena.plugin_experiments
```

```bash
uv run --no-sync python -m unittest discover -s scripts/tests
```

These need no cloud, SSH or AI model. While you work, run one file with `-p test_<name>.py`. [Testing](../testing.md) says what each file checks.

## When you are done

- Both commands above pass.
- A failing install makes `setup()` raise, and a test shows it.
- Nothing you start outlives the run.
- No key or password appears in code, logs or `build_config()`.
- Every new option is in `example_config.json`.
- The pull request says what you tested, and what you did not.

A live run counts only if it ends with `certified: true`. Afterwards, [delete the orchestration VM](../operate/index.md#remove-everything), even if the run failed. [Contribute](../contributing.md) covers the pull request.
