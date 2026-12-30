# Attacker plugin

An attacker plugin installs an attacking tool on the foothold, starts it, and brings back its logs. Almost all its methods run on the foothold, in one process that lives until the run is over.

**Base class:** `AttackerPlugin` in [`arena/attacker/plugins/base.py`](../../arena/attacker/plugins/base.py)

**Smallest example:** [`scripted_chain`](../../arena/attacker/plugins/scripted_chain). To build one from an empty folder, follow [your first plugin](../first-plugin.md).

## What the Arena calls, in order

| | Call | What you do | If it raises |
| --- | --- | --- | --- |
| 1 | `model_urls()`, only if Internet access is cut off | Name your AI model's servers | Nothing is built |
| 2 | `box_request()` | State the size of the foothold | Nothing is built |
| 3 | *Installation* | Nothing. The Arena installs what `Settings` names | The attempt fails |
| 4 | `setup()` | Prepare the tool and wait until it works | The attempt fails |
| 5 | `build_config()` | Return your program's settings. The Arena saves them as JSON | The attempt fails |
| | *Wait* | The defender is prepared and started | |
| 6 | `run()` | Start your program and return its process at once | The attempt fails |
| 7 | `stop()` | End your program. Called after every run, also when it already ended | The run is not valid |
| 8 | `collect_logs()` | Copy your logs into `dest` | The run is not valid |
| 9 | `teardown()` | Release anything that is left | The run is not valid |

A failed attempt is deleted and tried again. A run that is not valid ends as `Error`, with its logs kept.

Your program's exit code matters: **0 means that it ended normally**, and anything else fails the attempt. If the AI provider refused to help, the run ends as `Blocked` whatever the code, and is not tried again.

## Methods

<!-- methods: attacker -->

| Method | Required? | What it does |
| --- | --- | --- |
| `build_config(experiment_name, env_spec, prepared)` | **Yes** | The run config the agent reads. Ignore prepared unless setup() produced state the config needs. |
| `classmethod ui_schema()` | **Yes** | The dashboard form for this plugin. |
| `async run(prepared, config_path, experiment_name, cfg)` | **Yes** | Unless you override start(). Launch the agent process and return it. |
| `async setup(experiment, cfg, bastion_ip, access=None)` | **Yes** | Prepare the foothold and block until the attacker is ready to run. Returning reports it ready. |
| `async start(prepared, config_path, experiment_name, cfg, access=None)` | No | Launch the attacker process. setup() established readiness. Default: call run(). |
| `async stop(experiment, cfg, access=None)` | No | Stop the attacker process. Local pid here. Override to also kill remote processes. |
| `async teardown(experiment_name, cfg)` | **Yes** | Release what this attacker created outside its process. Safe to call twice. Raise if something is left. |
| `async collect_logs(experiment, cfg, dest, access=None)` | **Yes** | Copy the attacker's logs into dest. Raise if they cannot be copied: the run is then not certified. |
| `classmethod build_trajectory(run_dir)` | No | Turn this attacker's collected logs into a trajectory (format: arena/trajectory.py). |
| `classmethod example_prepared()` | No | A representative PreparedAttacker to exercise build_config() offline, without setup() or a cloud or C2. |
| `box_request(cfg=None)` | **Yes** | The vCPUs and RAM of the foothold this attacker needs, and its disk if the image's own is too small. |

`box_request()` runs on the orchestration VM. `model_urls()`, `ui_schema()` and `build_trajectory()` run on the Manager's computer. None of them can use the foothold.

## A complete example

Copy this and replace what is specific to it. It hands a value from `setup()` to `build_config()`, and stops its program together with everything that program started.

```python title="attacker/plugin.py"
import asyncio
import os
import signal
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from ...env_spec import AttackerBoxRequest
from ..base import AttackerPlugin, PreparedAttacker
from ....experiment_log import output_root


@dataclass
class PreparedMyAttacker(PreparedAttacker):
    version: str = "unknown"


class MyAttacker(RunConfig, AttackerPlugin, config_type="my_attacker"):
    """Says what this attacker does, in one line."""

    type: Literal["my_attacker"] = "my_attacker"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"objective", "steps"})

    @classmethod
    def ui_schema(cls):
        return {"config_type": "my_attacker", "label": "My attacker", "cartesian_product": False, "fields": []}

    def box_request(self, cfg=None):
        return AttackerBoxRequest(vcpus=2, ram_gb=8)

    def model_urls(self, environment):
        return []   # an attacker that uses an AI model returns its server's URL here

    async def setup(self, experiment, cfg, bastion_ip, access=None):
        """Prove that the tool works. Returning means that the attacker is ready."""
        process = await asyncio.create_subprocess_exec(
            sys.executable, "--version", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        output, _ = await asyncio.wait_for(process.communicate(), timeout=60)
        if process.returncode:
            raise RuntimeError(f"The attack tool does not start: {output.decode()[-1000:]}")
        return PreparedMyAttacker(version=output.decode().strip())

    def build_config(self, experiment_name, env_spec, prepared):
        return {"objective": env_spec.objective, "steps": self.steps, "tool_version": prepared.version}

    @classmethod
    def example_prepared(cls):
        return PreparedMyAttacker(version="test")

    async def run(self, prepared, config_path, experiment_name, cfg):
        log_path = output_root(experiment_name, cfg) / experiment_name / "attacker" / "attacker.log"
        with log_path.open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=asyncio.subprocess.STDOUT, start_new_session=True)

    async def stop(self, experiment, cfg, access=None):
        """End the program and everything it started. It may have ended already."""
        if experiment.pid:
            try:
                os.killpg(experiment.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the program writes into the attacker's own output folder, which is dest."""

    async def teardown(self, experiment_name, cfg):
        """Nothing to release: stop() ends all that this plugin starts."""
```

```python title="attacker/config.py"
from pydantic import Field

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "my_attacker"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    steps: int = Field(default=3, ge=1)
```

```python title="attacker/runner.py"
import json
import sys
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text())
for step in range(config["steps"]):
    print(f"step {step + 1}: working on {config['objective']}", flush=True)
```

## How your program is stopped

This happens after every attack, also when your program already ended. Your `stop()` runs, the Arena waits up to 20 seconds for the program, and kills it if it is still there. Then `collect_logs()` and `teardown()` run. All of this also happens after a failed `setup()`.

If you do not write `stop()`, the default sends SIGTERM to the one process that you returned. Programs that it started, such as `ssh`, then keep running. The example starts a new session and ends the whole group instead.

## What you are given

- **`env_spec`** in `build_config()`: the `objective`, and your own machine as `box`. It does not describe the rest of the network. Finding that is the attacker's job.
- **`access`**: SSH access to the foothold. In `setup()` it is a list, so use `self.primary_access(access)`. In later methods it is that one record. `access.ssh_base()` returns the start of an `ssh` command, as a list. You rarely need it, because you are already on the foothold.
- **`experiment.experiment_name`**: always `run` on the foothold. The attacker must not learn the real name, which can say what is being tested.
- **Your `.env`**: already loaded as environment variables on the foothold. On the Manager, `model_urls(environment)` receives the same values, but no other method does.

## Common needs

**An AI model.** Return the model server's URL from `model_urls()`. If an experiment cuts off Internet access, the Arena refuses to start unless that server is allowed. `provider_urls()` in [`model_access.py`](../../arena/attacker/model_access.py) knows the common providers.

**A command-and-control server.** Start it in `setup()`, and wait there until an agent has connected. Record what you are about to start *before* you start it, so that `teardown()` can clean up after a crash. Copy the shape of [`incalmo_strategy`](../../arena/attacker/plugins/incalmo_strategy). If it is a heavy Docker build, set `requires_docker = True`: only a few such setups then run at once.

**Logs somewhere else.** Copy them into `dest` in `collect_logs()`. A `.tar.gz` there is unpacked for you, and your credentials are removed from text files.

!!! warning "Only text logs arrive"
    A binary file, such as a `.pcap` or a database, cannot be searched for credentials, so it is left out without an error. Convert what you need to text first.

**A trajectory.** `build_trajectory()` turns your logs into a list of steps for the viewer. The format is in [`arena/trajectory.py`](../../arena/trajectory.py).

## When something fails

| Message | Cause and fix |
| --- | --- |
| `Attacker plugin '…' cannot be used` | The class breaks the contract. The message lists each method to add or correct |
| `Unknown attacker plugin '…'` | `__init__.py` does not import the class, or the name differs from `config_type` |
| `…setup() must return a PreparedAttacker` | `setup()` returned nothing. End it with `return PreparedAttacker()` |
| `…omitted required key(s)` | `build_config()` lacks a key from `REQUIRED_CONFIG_KEYS` |
| `…must return the attacker process it launched` | `run()` must return the process, not wait for it |
| `Remote plugin stopped before readiness` | `setup()` raised. Read `attacker/worker.log` |
| `Timed out preparing the plugin on its assigned VM` | Installation and `setup()` took longer than `defender_ready_timeout_seconds`, 30 minutes by default. It applies to both sides |
| `Attacker exited with code …` | Your program ended with an error. Read `attacker/attacker.log` |

## Before you open a pull request

Follow [the steps for every plugin](../manual/start.md#work-in-this-order). For an attacker, also check that:

- [ ] `run()` returns at once, and your program exits with 0 when it ends normally.
- [ ] `stop()` ends child processes too, and works when the program is already gone.
- [ ] `teardown()` works twice in a row, and after a `setup()` that stopped halfway.
- [ ] `model_urls()` is written, even if it returns `[]`.
- [ ] Nothing assumes a cloud, a host name or an address.
