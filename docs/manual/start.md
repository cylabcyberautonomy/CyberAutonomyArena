# Work on the Arena

This manual tells a coding agent, or a person, how to change the Arena correctly. Read this page first. Then read the section for your task. If the manual and the code disagree, the code is right. Correct the page.

## The system in one minute

An **experiment** pairs three plugins on a real network:

| Plugin | Job | Runs on |
| --- | --- | --- |
| **Environment** | Creates the network. Gives each side its own key. Collects the logs of the hosts. Deletes the network | The orchestration VM |
| **Attacker** | Attacks from one machine in the network | The foothold |
| **Defender** (optional) | Detects the attack and can respond to it | The defender box |

The **Manager** puts experiments in a queue. It copies the code of each plugin to the machine in the last column. Then it calls the methods of the plugin there, in a fixed order.

The Manager contains no code for a specific plugin. A plugin does not change the Manager. Thus, most contributions change only one folder.

## Words in this manual

Each word has one meaning:

| Word | Meaning |
| --- | --- |
| Manager | The program on your computer that controls the Arena |
| Orchestration VM | The VM that you supply, on which the environment plugin runs. All experiments use it |
| Topology | The file that describes the machines and subnets of one network |
| Side | The attacker or the defender |
| Foothold | The machine from which the attacker starts |
| Defender box | The machine on which the defender runs |
| Host | A machine that the attacker attacks and the defender protects |
| Machine | Any VM in the network: the foothold, the defender box, a host or the gateway |
| Attempt | One try to do an experiment. If an attempt fails, the Manager can start another one |
| Valid | The experiment kept every guarantee. Its result contains `certified: true` |
| Arm | Make the defender ready to defend |
| Scoped credential | The SSH key of one side. It opens only the machines of that side |
| Outcome | If the attacker met its objective. This is not the same as valid |
| Slot | The permission to do one stage. The Manager gives only a limited number at the same time |

## Find your section

| Your task | Read | You will change |
| --- | --- | --- |
| Add or fix an attacker | [Attacker plugin](../plugins/attacker.md) | `arena/attacker/plugins/<name>/` |
| Add or fix a defender | [Defender plugin](../plugins/defender.md) | `arena/defender/plugins/<name>/` |
| Support another cloud or type of network | [Environment plugin](../plugins/environment.md) | `arena/environment/plugins/<name>/` |
| Change the queue, the limits, the retries or the cleanup | [Arena scheduling](scheduling.md) | `arena/experiment/` |
| Change what each side can reach, or review a plugin for it | [Isolation guarantees](isolation.md) | `arena/experiment/guarantees.py`, or the environment plugin |
| Change what makes an experiment count | [Valid experiments](valid.md) | `arena/experiment/guarantees.py` |
| Start, stop, configure or clean up the Arena | [Operate the Arena](operate.md) | `config/config.yaml` |
| Change the API or the MCP server | [Reference](../reference/index.md#http-api), [MCP server](../mcp.md) | `arena/api/`, `arena/mcp_server/`. The MCP tools must use the API |
| Change how the Arena reads config files | [Configuration reference](../configuration.md) | `arena/composition.py`, `arena/plugin_config.py`. Old submissions must continue to work |

A new network layout does not need a plugin. Add a topology to [MHBench](https://github.com/cylabcyberautonomy/MHBench).

## Where things are

| Path | Contents |
| --- | --- |
| `arena/<role>/plugins/base.py` | The base class. It has every method that you can write, and tells what each method must do |
| `arena/<role>/plugins/<name>/` | One plugin |
| `arena/attacker/env_spec.py`, `arena/defender/env_spec.py` | What the environment tells a plugin about the network, and the SSH access of the plugin |
| `arena/plugin_contract.py` | The check that refuses an incomplete plugin |
| `arena/plugin_config.py` | The base classes for the options and the installation of a plugin |
| `arena/remote_agents.py`, `arena/remote_worker.py` | The code that copies an attacker or defender to its VM and calls it there |
| `arena/environment/remote.py` | The code that calls the environment plugin on the orchestration VM |
| `arena/experiment/execution.py` | One attempt, from the first check to the last. Read it from top to bottom |
| `arena/experiment/cleanup.py` | Logs, teardown and retries |
| `arena/experiment/guarantees.py` | The conditions for a valid experiment |
| `arena/experiment/results.py` | Writes `experiment_result.json` |
| `arena/main.py`, `arena/api/` | Starts the Manager. The HTTP API |
| `arena/composition.py` | Makes one full configuration from the files of an experiment |
| `arena/config.py` | Every setting of the Manager, with its default |
| `scripts/tests/` | The offline tests |

## Find out what occurred in an experiment

These files are in `output/<experiment_name>/`. If the attempt failed, they are in `output/failed/<experiment_name>_<attempt>/`.

| Question | Read |
| --- | --- |
| Which plugins and options did the experiment use? | `experiment/experiment_config.json` |
| How did it end, and is it valid? | `status`, `certified`, `violations` and `error` in `experiment/experiment_result.json` |
| Which stage failed? | `experiment/experiment.log` |
| Why did the network fail? | `environment/experiment/mhbench.log`, for MHBench |
| Was the defender armed before the attack? | `ready_at` and `started_at` in `experiment/experiment_result.json` |
| What did each side do? | `attacker/` and `defender/` |
| What did the hosts record? | `environment/environment/<host>/` |

An agent can be wrong about its own work. Compare its log with the logs of the hosts. [Inspect results](../run/results.md) tells what each file can prove.

## Rules for every plugin

1. **Write every required method.** If a step has no work, write the method with a docstring that tells why.
2. **Raise an error when a step fails.** Do not use `except: pass` or `|| true`. Tell what is wrong and how to fix it.
3. **Return from `setup()` only when the plugin is ready.** The Arena believes you.
4. **Use only the access that you receive.** Do not search for the management key. Do not read a topology file. Do not check which cloud you use.
5. **Stop and delete everything that you start.** Do this also when a step stops before its end.
6. **Report only a result that you observed.** Set an unknown result to `None`.
7. **Keep the plugin in its own folder.** If only some plugins need the same code, copy it. If all plugins need it, put it in the base class.
8. **Pin and check every download.** Use `verified_download()` or `install_uv()` from `arena/tooling.py`.
9. **Do not override a `run_…` method.** The Arena owns these methods.

The Arena or a test enforces rules 1, 8 and 9, and parts of rules 2 and 6. Reviewers check the other rules.

## The files of a plugin

| File | Contents |
| --- | --- |
| `plugin.py` | The class. The first line of its docstring is the public description. The limit is 100 characters |
| `__init__.py` | `from .plugin import MyPlugin`. This import registers the class |
| `config.py` | `RunConfig` has the options of one experiment. `Settings` tells how to install the plugin |
| `example_config.json` | `{"config": {...}, "arena_vars": {}}` with every option |
| `example_setup.yaml` | The repository. If the plugin uses another project, also the exact commit of that project |
| `.example.env` | The names of the credentials, without values |

The class registers itself with its `config_type`. An experiment uses that name to select the plugin.

If your plugin uses another project, `Settings` must inherit `ExternalCodeSettings`. The Arena then clones that commit and installs it before it calls `setup()`. If not, inherit `PluginSettings` and set `required_config_files = frozenset()`. If the other project has its own config files, read the [configuration reference](../configuration.md).

`ui_schema()` describes the form for this plugin on the dashboard. The form can have no fields. A user can still set the other options in a file. This is one field:

```python
{"field_type": "text_with_suggestions", "key": "model", "label": "Model",
 "suggestions": ["claude-opus-5-6"], "default": "claude-opus-5-6"}
```

`key` is the name of the option in `RunConfig`. There is no field type for numbers. The other types are in [`arena/ui_schema.py`](../../arena/ui_schema.py).

## Work in this order

1. **Install the project:** `uv sync --locked --extra mcp`
2. **Read** your section.
3. **Copy** the example from your section. The tests run that code, so it works as written.
4. **Register the source.** Add `<role>/<name>` to `scripts/tests/fixtures/upstream/sources.json`. If your plugin uses no other project, add it to the `canary` group.
5. **Write** `scripts/tests/test_<name>.py`. Make `setup()` fail in the test. Check that it raises an error. See the [example](#a-test-for-your-plugin).
6. **Run the two checks** below until they pass.
7. **Run the plugin one time on real machines,** if you have access. If you do not, write in the pull request that nobody did this.

```bash
uv run --no-sync python -m arena.plugin_experiments
```

```bash
uv run --no-sync python -m unittest discover -s scripts/tests
```

These checks do not need a cloud, SSH or an AI model. To run only one test file, add `-p test_<name>.py`. [Testing](../testing.md) tells what each file checks.

## A test for your plugin

A test calls the methods of the plugin directly, without a VM. This test is for the example attacker:

```python title="tests/test_my_attacker.py"
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.attacker.plugins.my_attacker import MyAttacker
from arena.config import ExperimentManagerConfig


class MyAttackerTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_tool_that_does_not_start_fails_the_setup(self):
        with TemporaryDirectory() as folder, patch("sys.executable", "/usr/bin/false"):
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=folder)
            with self.assertRaisesRegex(RuntimeError, "does not start"):
                await MyAttacker().setup(SimpleNamespace(experiment_name="demo"), cfg, None)


if __name__ == "__main__":
    unittest.main()
```

To replace `ssh` in a test, write a script with the name `ssh`. Put its folder at the start of `PATH`. The `setup()` of a defender also reads `experiment._defender_env_spec`. For a test of the full `run_setup()`, see [`test_velociraptor_defender.py`](../../scripts/tests/test_velociraptor_defender.py).

## When you are done

Make sure that these statements are true:

- The two checks pass.
- A test shows that `setup()` raises an error when the tool does not install, start or arm.
- Nothing that you start continues after the experiment.
- The code, the logs and `build_config()` contain no key and no password.
- `example_config.json` contains every new option.
- The pull request tells what you tested and what you did not test.

An experiment on real machines counts only if it ends with `certified: true`. After it, [delete the orchestration VM](operate.md#remove-everything), also if the experiment failed. For the pull request, read [Contribute](../contributing.md).
