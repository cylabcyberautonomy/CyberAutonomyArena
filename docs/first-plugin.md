# Your first plugin

You will write an attacker that runs one command on its foothold. That is not much of an attack, but it is a complete
plugin, and the tests run the code on this page to make sure that it works.

You need the arena [installed](getting-started.md#1-install-the-arena). You need no cloud account. It takes seven
small files.

## 1. Create the folder

```bash
mkdir arena/attacker/plugins/hello_attacker
cd arena/attacker/plugins/hello_attacker
```

The arena finds plugins by looking in this folder, so there is no list to add yours to. The next steps create files
inside it.

## 2. Describe the options

`RunConfig` holds the options that someone can choose for each experiment. `Settings` holds what is needed to install
the plugin. This one installs nothing.

```python title="config.py"
from pydantic import Field

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "hello_attacker"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    command: str = Field(default="id", min_length=1)
```

## 3. Write the plugin

```python title="plugin.py"
import asyncio
import sys
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from ...env_spec import AttackerBoxRequest
from ..base import AttackerPlugin, PreparedAttacker
from ....experiment_log import output_root


class HelloAttacker(RunConfig, AttackerPlugin, config_type="hello_attacker"):
    """Runs one shell command on the foothold."""

    type: Literal["hello_attacker"] = "hello_attacker"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"command"})

    @classmethod
    def ui_schema(cls):
        return {
            "config_type": "hello_attacker",
            "label": "Hello attacker",
            "cartesian_product": False,
            "fields": [{"field_type": "text_with_suggestions", "key": "command", "label": "Command",
                        "suggestions": ["id", "hostname"], "default": "id"}],
        }

    def box_request(self, cfg=None):
        return AttackerBoxRequest(vcpus=2, ram_gb=8)

    async def setup(self, experiment, cfg, bastion_ip, access=None):
        """Nothing to install: the foothold already has a shell."""
        return PreparedAttacker()

    def build_config(self, experiment_name, env_spec, prepared):
        return {"command": self.command}

    async def run(self, prepared, config_path, experiment_name, cfg):
        log_path = output_root(experiment_name, cfg) / experiment_name / "attacker" / "attacker.log"
        with log_path.open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=asyncio.subprocess.STDOUT)

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the program writes into the attacker's own output folder."""

    async def teardown(self, experiment_name, cfg):
        """Nothing to release: the program is all that this plugin starts."""
```

- `config_type="hello_attacker"` registers the plugin under that name.
- The docstring is required. Its first line becomes the description on the system map and in these pages.
- `ui_schema()` describes the form on the dashboard.
- `box_request()` is required. It states how many vCPUs and how much memory the foothold needs.
- `setup()`, `collect_logs()` and `teardown()` are required even when they have nothing to do. Say why in the docstring.
- `build_config()` returns the settings for your program. The arena saves them as JSON.
- `REQUIRED_CONFIG_KEYS` lists what your program cannot do without. The arena stops early if one is missing.
- `run()` starts your program and returns at once. The arena then waits for the program to end.

The arena copies the plugin to the foothold and calls these methods there, so `run()` starts the program on the machine
that you attack from.

```python title="__init__.py"
from .plugin import HelloAttacker
```

## 4. Write the program

This is the attack itself. Exit code 0 means that it ended normally. Any other code marks the experiment as failed.

```python title="runner.py"
import json
import subprocess
import sys
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text())
sys.exit(subprocess.run(config["command"], shell=True).returncode)
```

## 5. Add the example files

Other people copy these to use your plugin, so every option belongs in them.

```yaml title="example_setup.yaml"
repository: https://github.com/cylabcyberautonomy/CyberAutonomyArena.git
```

```json title="example_config.json"
{
  "config": {
    "command": "id"
  },
  "arena_vars": {}
}
```

```shell title=".example.env"
# This plugin needs no credentials.
```

A plugin that wraps another project puts that project's repository, and the exact commit, in `example_setup.yaml`.

## 6. Run the checks

Go back to the top of the repository and run:

```bash
uv run --no-sync python -m unittest discover -s scripts/tests
```

One test fails, on purpose:

```text
AssertionError: Items in the first set but not the second:
'attacker/hello_attacker'
```

The arena keeps a list of where each plugin's code comes from. Open `scripts/tests/fixtures/upstream/sources.json` and
add `"attacker/hello_attacker"` to the `plugins` of `canary`, which is the group for plugins that wrap no other project.
Run the tests again, and they pass.

For a plugin that does wrap another project, add an entry of its own instead.
[Testing](testing.md#running-locally) explains what goes in it.

## 7. Check an experiment that uses it

Give both plugins their private files:

```bash
cp arena/attacker/plugins/hello_attacker/example_setup.yaml arena/attacker/plugins/hello_attacker/setup.yaml
cp arena/attacker/plugins/hello_attacker/.example.env arena/attacker/plugins/hello_attacker/.env
cp arena/environment/plugins/mhbench/example_setup.yaml arena/environment/plugins/mhbench/setup.yaml
cp arena/environment/plugins/mhbench/.example.env arena/environment/plugins/mhbench/.env
```

Then save this experiment as `config/experiments/hello.yaml`:

```yaml title="hello.yaml"
defaults:
  - environment: mhbench
  - attacker: hello_attacker
  - _self_
experiment:
  experiment_name: hello
environment:
  experiment_config: ../../arena/environment/plugins/mhbench/example_config.json
attacker:
  experiment_config: ../../arena/attacker/plugins/hello_attacker/example_config.json
```

And check it. Nothing is started:

```bash
uv run --no-sync python -m arena.composition --arena-config config/example_config.yaml --config config/experiments/hello.yaml
```

The answer starts with `"valid": true`. To run it for real, continue from
[connecting the arena to your orchestration VM](getting-started.md#2-connect-the-arena-to-your-orchestration-vm).

## Next steps

- Install a real tool in `setup()`: [attackers](attackers.md)
- Defend instead of attack: [defenders](defenders.md)
- Before you open a pull request: [what reviewers look for](contributing.md#what-reviewers-look-for)
