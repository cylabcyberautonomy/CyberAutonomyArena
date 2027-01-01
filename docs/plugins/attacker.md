# Attacker plugin

An attacker plugin installs an attack tool on the foothold, starts it and returns its logs. Most of its methods run on the foothold. They run in one process, which continues until the end of the attempt.

**Base class:** `AttackerPlugin` in [`arena/attacker/plugins/base.py`](../../arena/attacker/plugins/base.py)

**Smallest example:** [`scripted_chain`](../../arena/attacker/plugins/scripted_chain). To start from an empty folder, use [your first plugin](../first-plugin.md).

## What the Arena calls, in order

| | Call | What you do | If it raises an error |
| --- | --- | --- | --- |
| 1 | `model_urls()`, only if the experiment blocks Internet access | Return the servers of your AI model | The Arena creates no machines |
| 2 | `box_request()` | Return the size of the foothold | The Arena creates no machines |
| 3 | *Installation* | Nothing. The Arena installs what `Settings` contains | The attempt fails |
| 4 | `setup()` | Prepare the tool. Wait until it works | The attempt fails |
| 5 | `build_config()` | Return the settings of your program. The Arena saves them as JSON | The attempt fails |
| | *Wait* | Nothing. The Arena prepares and starts the defender | |
| 6 | `run()` | Start your program. Return its process immediately | The attempt fails |
| 7 | `stop()` | Stop your program. The Arena always calls this method, also when your program already stopped | The experiment is not valid |
| 8 | `collect_logs()` | Copy your logs into `dest` | The experiment is not valid |
| 9 | `teardown()` | Release everything that remains | The experiment is not valid |

If an attempt fails, the Arena deletes it and tries again. If an experiment is not valid, its status is `Error` and the Arena keeps its logs.

The exit code of your program is important. **0 means that the program completed.** All other codes mean that the attempt failed. There is one exception. If the AI provider refused the request, the status is `Blocked` for all exit codes, and there is no retry.

## Methods

<!-- methods: attacker -->

| Method | Required? | What it does |
| --- | --- | --- |
| `build_config(experiment_name, env_spec, prepared)` | **Yes** | Return the settings that your program reads. prepared is the result of setup(). |
| `classmethod ui_schema()` | **Yes** | Return the form for this plugin on the dashboard. |
| `async run(prepared, config_path, experiment_name, cfg)` | **Yes** | Unless you override start(). Start your program and return its process. |
| `async setup(experiment, cfg, bastion_ip, access=None)` | **Yes** | Prepare the foothold. Return only when the attacker is ready to run. |
| `async start(prepared, config_path, experiment_name, cfg, access=None)` | No | Start your program and return its process. Override it if you need access. Default: call run(). |
| `async stop(experiment, cfg, access=None)` | No | Stop your program. Default: send SIGTERM to the process that run() returned, and to no other process. |
| `async teardown(experiment_name, cfg)` | **Yes** | Release what the attacker created outside its process. A second call must also work. Raise an error if something remains. |
| `async collect_logs(experiment, cfg, dest, access=None)` | **Yes** | Copy the logs of the attacker into dest. Raise an error if this fails. The experiment is then not valid. |
| `classmethod build_trajectory(run_dir)` | No | Change the collected logs into a trajectory. The format is in arena/trajectory.py. |
| `classmethod example_prepared()` | No | Return an example of the result of setup(). The tests use it to call build_config() without a VM. |
| `box_request(cfg=None)` | **Yes** | Return the vCPUs and RAM that the foothold needs. Add the disk size only if the disk of the image is too small. |
| `model_urls(environment)` | No | Return the URLs of the AI model servers that the attacker calls. Return [] if it uses no model. Without this method, the attacker cannot run in an experiment that blocks Internet access. |

`box_request()` runs on the orchestration VM. `model_urls()`, `ui_schema()` and `build_trajectory()` run on the computer of the Manager. These four methods cannot use the foothold.

## A complete example

Copy this example and replace the parts that are specific to it. The example sends a value from `setup()` to `build_config()`. Its `stop()` stops the program and all processes that the program started.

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

## How the Arena stops your program

The Arena does these steps after every attack, and also after a `setup()` that failed:

1. It calls your `stop()`.
2. It waits a maximum of 20 seconds for your program. If the program continues, the Arena kills it.
3. It calls `collect_logs()`.
4. It calls `teardown()`.

If you do not write `stop()`, the default sends SIGTERM only to the process that you returned. Other processes that your program started, for example `ssh`, then continue. The example prevents this. It starts a new session and stops the full process group.

## What you receive

- **`env_spec`** in `build_config()`: the `objective`, and your machine as `box`. It does not describe the other parts of the network. The attacker must find them.
- **`access`**: the SSH access to the foothold. In `setup()` it is a list, so use `self.primary_access(access)`. In later methods it is one record. `access.ssh_base()` returns the first part of an `ssh` command, as a list. You usually do not need it, because your code already runs on the foothold.
- **`experiment.experiment_name`**: always `run` on the foothold. The attacker must not know the real name, because that name can tell what the experiment tests.
- **Your `.env`**: on the foothold, its values are environment variables. On the Manager, only `model_urls(environment)` receives these values.

## Common needs

**An AI model.** Return the URL of the model server from `model_urls()`. If an experiment blocks Internet access and does not permit that server, the Arena does not start the experiment. `provider_urls()` in [`model_access.py`](../../arena/attacker/model_access.py) returns the URLs of the common providers.

**A command-and-control server.** Start it in `setup()`. Wait there until an agent connects. Write a record of what you will start *before* you start it, so that `teardown()` can stop it after a crash. Use the structure of [`incalmo_strategy`](../../arena/attacker/plugins/incalmo_strategy). If the server needs a large Docker build, set `requires_docker = True`. The Arena then runs only a small number of these setups at the same time.

**Logs in another location.** Copy them into `dest` in `collect_logs()`. The Arena extracts a `.tar.gz` file there. It also deletes your credentials from text files.

!!! warning "The Arena copies only text logs"
    The Arena cannot search a binary file for credentials, for example a `.pcap` file or a database. Thus, it does not copy the file, and it gives no error. If you need the data, first convert it to text.

**A trajectory.** `build_trajectory()` changes your logs into a list of steps for the viewer. The format is in [`arena/trajectory.py`](../../arena/trajectory.py).

## When something fails

| Message | Cause and solution |
| --- | --- |
| `Attacker plugin '…' cannot be used` | The class does not obey the plugin contract. The message contains each method to add or fix |
| `Unknown attacker plugin '…'` | `__init__.py` does not import the class, or the name is different from `config_type` |
| `…setup() must return a PreparedAttacker` | `setup()` returned nothing. End it with `return PreparedAttacker()` |
| `…omitted required key(s)` | The result of `build_config()` does not contain a key from `REQUIRED_CONFIG_KEYS` |
| `…must return the attacker process it launched` | `run()` must return the process. It must not wait for the process |
| `Remote plugin stopped before readiness` | `setup()` raised an error. Read `attacker/worker.log` |
| `Timed out preparing the plugin on its assigned VM` | The installation and `setup()` took longer than `defender_ready_timeout_seconds`. The default is 30 minutes. This limit applies to attackers and defenders |
| `Attacker exited with code …` | Your program stopped with an error. Read `attacker/attacker.log` |

## Before you open a pull request

Do [the steps for every plugin](../manual/start.md#work-in-this-order). For an attacker, also make sure that these statements are true:

- [ ] `run()` returns immediately. Your program exits with 0 when it completes.
- [ ] `stop()` also stops child processes. It gives no error when the program already stopped.
- [ ] `teardown()` works two times in sequence. It also works after a `setup()` that failed before its end.
- [ ] The class has `model_urls()`, also if the method returns `[]`.
- [ ] The code does not depend on a specific cloud, host name or address.
