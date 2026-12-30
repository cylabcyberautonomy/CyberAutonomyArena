# Defender plugin

A defender plugin installs a defensive system on its own machine and proves that the system can defend. It keeps the system in operation until the attack ends. Most of its methods run on the defender box. They run in one process, which continues until the end of the attempt.

**Base class:** `DefenderPlugin` in [`arena/defender/plugins/base.py`](../../arena/defender/plugins/base.py)

**Start from** the [complete example](#a-complete-example) below. A defender has the same structure as an [attacker](attacker.md).

!!! warning "The most important rule"
    The attack starts after `setup()` returns and your program runs. If `setup()` returns too early, the attacker attacks a network without a defense, but the result says that the network had one. The Arena cannot detect this.

## What the Arena calls, in order

| | Call | What you do | If it raises an error |
| --- | --- | --- | --- |
| 1 | `box_request()` | Return the size of the box | The Arena creates no machines |
| 2 | `box_ingress()` | Return the ports that hosts must reach | The attempt fails |
| 3 | *Installation* | Nothing. The Arena installs what `Settings` contains | The attempt fails |
| 4 | `setup()` | **Arm the defender. Wait until it is armed** | The attempt fails |
| 5 | `build_config()` | Return the settings of your program. The Arena saves them as JSON | The attempt fails |
| 6 | `run()` or `start()` | Return your program, which must run | The attempt fails |
| | *Attack* | Your program must run during the full attack. If it stops, the Arena stops the attack | The attempt fails |
| 7 | `stop()` | Stop your program after the attack | The experiment is not valid |
| 8 | `collect_logs()` | Copy your logs into `dest` | The experiment is not valid |
| 9 | `teardown()` | Release everything that remains | The experiment is not valid |

At step 2, the attacker is ready and waits. If an attempt fails, the Arena deletes it and tries again. If an experiment is not valid, its status is `Error` and the Arena keeps its logs.

## Methods

<!-- methods: defender -->

| Method | Required? | What it does |
| --- | --- | --- |
| `build_config(experiment_name, env_spec, prepared)` | **Yes** | Return the settings that your program reads. prepared is the result of setup(). |
| `classmethod ui_schema()` | **Yes** | Return the form for this plugin on the dashboard. |
| `async run(config_path, experiment_name, cfg)` | **Yes** | Unless you override start(). Start your program and return its process. |
| `async setup(experiment, cfg, bastion_ip=None, access=None)` | **Yes** | Arm the defender. Return a PreparedDefender only when the defender is armed. |
| `async start(prepared, config_path, experiment_name, cfg, access=None)` | No | Return the process of your program. Override it if setup() already started the program. Default: call run(). |
| `async stop(experiment, cfg, access=None)` | No | Stop your program. Default: send SIGTERM to the process that you returned, and to no other process. |
| `async teardown(experiment_name, cfg)` | **Yes** | Release what the defender created outside its process. A second call must also work. Raise an error if something remains. |
| `async collect_logs(experiment, cfg, dest, access=None)` | **Yes** | Copy the logs of the defender into dest. Raise an error if this fails. The experiment is then not valid. |
| `classmethod example_prepared()` | No | Return an example of the result of setup(). The tests use it to call build_config() without a VM. |
| `box_request(cfg=None)` | **Yes** | Return the vCPUs, RAM and disk that the box needs. The environment creates the box. |
| `box_ingress()` | **Yes** | Return the ports of the box that the environment must open, for each kind. Return {} for no ports. |

`box_request()` runs on the orchestration VM. `box_ingress()` and `ui_schema()` run on the computer of the Manager. These three methods cannot use the box. `run()` does not have the `prepared` argument that the `run()` of an attacker has.

## A complete example

This defender connects to every host and records which users are logged in. It is armed when every host answered. `setup()` starts the program, and `start()` returns that same program.

Use this structure if the program needs data in memory from the time when it armed. If it does not, install the tool in `setup()` and start it in `run()`. Then you do not need `start()`.

```python title="defender/plugin.py"
import asyncio
import json
import os
import signal
import sys
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from ...env_spec import DefenderBoxRequest
from ..base import DefenderPlugin, PreparedDefender
from ....experiment_log import output_root

_ARMED = {}   # experiment name: the program that setup() started


class MyDefender(RunConfig, DefenderPlugin, config_type="my_defender"):
    """Says what this defender does, in one line."""

    type: Literal["my_defender"] = "my_defender"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"hosts", "poll_seconds"})

    @classmethod
    def ui_schema(cls):
        return {"config_type": "my_defender", "label": "My defender", "cartesian_product": False, "fields": []}

    def box_request(self, cfg=None):
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)

    def box_ingress(self):
        """No ports: this defender connects to the hosts itself."""
        return {}

    def build_config(self, experiment_name, env_spec, prepared):
        return {"hosts": [host.ip for host in env_spec.hosts], "poll_seconds": self.poll_seconds}

    async def setup(self, experiment, cfg, bastion_ip=None, access=None):
        """Start the program, and wait until it reports that it is armed."""
        name = experiment.experiment_name
        folder = output_root(name, cfg) / name / "defender"
        folder.mkdir(parents=True, exist_ok=True)
        ready, config = folder / "armed", folder / "runner_config.json"
        ready.unlink(missing_ok=True)
        env_spec, routes = experiment._defender_env_spec, {entry.host: entry for entry in access}
        # The Arena writes its own file after setup(), so the program gets its SSH commands here.
        config.write_text(json.dumps({**self.build_config(name, env_spec, PreparedDefender()),
                                      "ssh": {host.name: routes[host.ip].ssh_base() for host in env_spec.hosts}}))
        with (folder / "defender.log").open("a") as log:
            process = await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config), str(ready),
                stdout=log, stderr=asyncio.subprocess.STDOUT, start_new_session=True)
        _ARMED[name] = process   # recorded before waiting, so that teardown() can end it
        deadline = asyncio.get_running_loop().time() + self.arm_timeout_seconds
        while not ready.exists():
            if process.returncode is not None:
                raise RuntimeError(f"The defender exited with code {process.returncode} before it was armed. "
                                   "See defender.log")
            if asyncio.get_running_loop().time() > deadline:
                raise RuntimeError(f"Not every host answered within {self.arm_timeout_seconds:g} seconds. See "
                                   "defender.log for the SSH errors")
            await asyncio.sleep(0.2)
        return PreparedDefender()

    async def start(self, prepared, config_path, experiment_name, cfg, access=None):
        """Hand over the program that setup() armed. A second one would not be armed."""
        return _ARMED[experiment_name]

    async def stop(self, experiment, cfg, access=None):
        """End the program and its SSH connections. It may have ended already."""
        if experiment.defender_pid:
            try:
                os.killpg(experiment.defender_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the program writes into the defender's own output folder, which is dest."""

    async def teardown(self, experiment_name, cfg):
        """End the program if setup() stopped halfway, because stop() then never knew about it."""
        process = _ARMED.pop(experiment_name, None)
        if process is not None and process.returncode is None:
            os.killpg(process.pid, signal.SIGKILL)
            await process.wait()
```

```python title="defender/config.py"
from pydantic import Field

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "my_defender"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    poll_seconds: float = Field(default=5, gt=0)
    arm_timeout_seconds: float = Field(default=300, gt=0)
```

```python title="defender/runner.py"
import json
import subprocess
import sys
import time
from pathlib import Path

config, ready = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2])


def logins(ssh):
    """Who is logged in to a host, or None if it does not answer."""
    try:
        result = subprocess.run([*ssh, "who"], capture_output=True, text=True, timeout=20)   # ssh_base() sets no limit
    except subprocess.TimeoutExpired:
        return print("no answer within 20 seconds", flush=True)
    return result.stdout if result.returncode == 0 else print(result.stderr.strip()[-500:], flush=True)


silent = set(config["ssh"])
while True:                        # keep running until the Arena stops this program, also when a host is gone
    for name, ssh in config["ssh"].items():
        seen = logins(ssh)
        print(f"{name}: {'did not answer' if seen is None else seen.strip() or 'nobody'}", flush=True)
        if seen is not None:
            silent.discard(name)
    if not silent and not ready.exists():
        print("armed", flush=True)
        ready.touch()              # only now, because every host has answered
    time.sleep(config["poll_seconds"])
```

## How the Arena stops your program

The Arena does these steps after the attack, and also after a `setup()` that failed:

1. It calls your `stop()`.
2. It waits a maximum of 20 seconds for your program. If the program continues, the Arena kills it.
3. It calls `collect_logs()`.
4. It calls `teardown()`.

If you do not write `stop()`, the default sends SIGTERM only to the process that you returned. Other processes that your program started, for example `ssh`, then continue. The example prevents this. It starts a new session and stops the full process group.

## What you receive

- **`env_spec`**: the `objective`, your `box`, and the `hosts` and `subnets` that you protect. A host has a `name`, `ip`, `role` and `users`.
- **`access`**: one SSH record for each host. The last record is for your box. A record has a `name`, `host`, `user`, `port` and `ssh_key`. Its `host` is equal to the `ip` of a host in `env_spec`. On the box, `entry.ssh_base()` returns the first part of an `ssh` command that reaches the host. It has no time limit, so add one.
- **`config_path`** in `run()` and `start()`: the file with the result of `build_config()`. The Arena adds `defender_env_spec`, `defender_setup_access`, `management_ip`, `bastion_ip` and `log_dir`. This file does not exist during `setup()`. The result of `build_config()` must not contain keys.
- **Your `.env`**: its values are environment variables, on the box only.

!!! warning "`primary_access()` returns a host, not your box"
    `start()`, `stop()` and `collect_logs()` also receive the record of a host as `access`. To find your box, use the record whose `host` is equal to `env_spec.box.ip`.

## Common needs

**The size of the box.** The Arena does not measure what you need. For an SSH client such as the example, 2 vCPUs and 8 GB are sufficient. Elasticsearch or a group of containers needs more. See the sizes in the existing plugins.

**Logs.** The Arena copies the files that you write into the output folder of the defender. [It copies only text files](attacker.md#common-needs).

**Telemetry from the hosts.** Hosts cannot connect to your box directly. Ask for a port. A relay then sends the data to that port:

```python
def box_ingress(self):
    return {"telemetry": [9200]}
```

`telemetry` receives the data from the sensors on the hosts. `forward` sends other connections from the hosts to your box, for example from an agent that you install on them. Ask only for the ports that you use.

**Elasticsearch on the box.** Copy the code and the scripts from [`llm_soc`](../../arena/defender/plugins/llm_soc). Each plugin that needs this code has its own copy. This is intentional.

**A server to which agents connect.** See [`velociraptor`](../../arena/defender/plugins/velociraptor). It waits until its clients are enrolled.

**A change to the network during the attack.** Set `uses_env_actions = True` on the class. During `setup()` and the attack, your program can then ask the environment to add, remove or rebuild a host:

```text
POST http://127.0.0.1:<experiment._env_action_box_port>/environment/action
X-Arena-Token: <experiment._env_action_token>

{"experiment_name": "...", "action": {"kind": "AddHost", "name": "decoy1", "role": "decoy"}}
```

Read the port and the token in `setup()`. The other kinds are `RemoveHost` and `RebuildHost`, which need a `target`. Always check `ok` in the answer. If the environment refuses the action, the answer contains `ok: false` and an `error`. The fields are in [`env_requests.py`](../../arena/environment/env_requests.py). Do not call the cloud directly.

## When something fails

| Message | Cause and solution |
| --- | --- |
| `Defender plugin '…' cannot be used` | The class does not obey the plugin contract. The message contains each method to add or fix |
| `Failed to start defender — …` | `setup()`, a port or `start()` failed. Read `defender/worker.log` |
| `…setup() must return a PreparedDefender` | End `setup()` with `return PreparedDefender()` |
| `Timed out preparing the plugin on its assigned VM` | The installation and `setup()` took longer than `defender_ready_timeout_seconds`. The default is 30 minutes |
| `Attack aborted — the defender is not running` | Your program stopped during the attack. Read `defender/defender.log` |
| `…the environment built no defender box` | The environment does not support defenders |
| `…issues env-actions … but the environment does not support it` | Use another environment, or delete `uses_env_actions` |

## Before you open a pull request

Do [the steps for every plugin](../manual/start.md#work-in-this-order). For a defender, also make sure that these statements are true:

- [ ] `setup()` waits for proof that the defense works. The wait has a time limit. If the proof does not come, `setup()` raises an error.
- [ ] The program continues when nothing happens, and when a host does not answer.
- [ ] If a mode only watches, its name, its log and its results say so.
- [ ] `box_ingress()` returns every port that you use, and no other port.
- [ ] Your logs contain each change that you make to a host. The logs of the hosts are also evidence.
