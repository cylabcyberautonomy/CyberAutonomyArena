# Defender plugin

A defender plugin installs a defensive system on its own machine, proves that it can defend, and keeps it running until the attack is over. Almost all its methods run on the defender box, in one process that lives until the run is over.

**Base class:** `DefenderPlugin` in [`arena/defender/plugins/base.py`](../../arena/defender/plugins/base.py)

**Start from** the [complete example](#a-complete-example) below. It has the same shape as an [attacker](attacker.md).

!!! warning "The rule that matters most"
    The attack starts after `setup()` returns and your program is running. If `setup()` returns too early, the experiment measures an attack on an undefended network and calls it defended. The Arena cannot detect this.

## What the Arena calls, in order

| | Call | What you do | If it raises |
| --- | --- | --- | --- |
| 1 | `box_request()` | State the size of the box | Nothing is built |
| 2 | `box_ingress()` | Name the ports that hosts must reach | The attempt fails |
| 3 | *Installation* | Nothing. The Arena installs what `Settings` names | The attempt fails |
| 4 | `setup()` | **Arm the defender, and wait until it is armed** | The attempt fails |
| 5 | `build_config()` | Return your program's settings. The Arena saves them as JSON | The attempt fails |
| 6 | `run()` or `start()` | Return your running program | The attempt fails |
| | *Attack* | Your program must run the whole time. If it ends, the attack is stopped | The attempt fails |
| 7 | `stop()` | End your program, once the attack is over | The run is not valid |
| 8 | `collect_logs()` | Copy your logs into `dest` | The run is not valid |
| 9 | `teardown()` | Release anything that is left | The run is not valid |

The attacker is already prepared when step 2 happens, and waits. A failed attempt is deleted and tried again. A run that is not valid ends as `Error`, with its logs kept.

## Methods

<!-- methods: defender -->

| Method | Required? | What it does |
| --- | --- | --- |
| `build_config(experiment_name, env_spec, prepared)` | **Yes** | The run config the runner reads. Ignore prepared unless setup() produced state the config needs. |
| `classmethod ui_schema()` | **Yes** | The dashboard form for this plugin. |
| `async run(config_path, experiment_name, cfg)` | **Yes** | Unless you override start(). Launch the reactive-loop process and return it. |
| `async setup(experiment, cfg, bastion_ip=None, access=None)` | **Yes** | Arm the defender and block until it is actually armed, then return a PreparedDefender. There is no default: returning reports the defender ready. |
| `async start(prepared, config_path, experiment_name, cfg, access=None)` | No | Default: call run(). Launch the reactive loop and return the process. setup() established arming. |
| `async stop(experiment, cfg, access=None)` | No | Stop the defender process. Local pid here. Override to use access for a cleaner remote kill. |
| `async teardown(experiment_name, cfg)` | **Yes** | Release what this defender created outside its process. Safe to call twice. Raise if something is left. |
| `async collect_logs(experiment, cfg, dest, access=None)` | **Yes** | Copy the defender's logs into dest. Raise if they cannot be copied: the run is then not certified. |
| `classmethod example_prepared()` | No | A representative PreparedDefender to exercise build_config() offline, without setup() or a cloud or box ES. |
| `box_request(cfg=None)` | **Yes** | The vCPUs, RAM and disk of the box this defender's stack needs. The environment builds it. |
| `box_ingress()` | **Yes** | The box-ingress ports this defender needs the environment to open, by kind. Return {} for none. |

`box_request()` runs on the orchestration VM. `box_ingress()` and `ui_schema()` run on the Manager's computer. None of them can use the box. `run()` takes one argument fewer than an attacker's.

## A complete example

This defender logs in to every host and records who is there. It is armed once every host has answered. It starts its program in `setup()`, and `start()` hands over that same program. Use this pattern when arming and defending share memory. If they do not, install in `setup()`, launch in `run()`, and leave out `start()`.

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

## How your program is stopped

This happens once the attack is over. Your `stop()` runs, the Arena waits up to 20 seconds for the program, and kills it if it is still there. Then `collect_logs()` and `teardown()` run. All of this also happens after a failed `setup()`.

If you do not write `stop()`, the default sends SIGTERM to the one process that you returned. Programs that it started, such as `ssh`, then keep running. The example starts a new session and ends the whole group instead.

## What you are given

- **`env_spec`**: the `objective`, your `box`, and the `hosts` and `subnets` that you protect. A host has a `name`, `ip`, `role` and `users`.
- **`access`**: one SSH record for each host, and the last one for your box. A record has a `name`, `host`, `user`, `port` and `ssh_key`. Its `host` equals the `ip` of a host in `env_spec`. From the box, `entry.ssh_base()` returns the start of an `ssh` command that reaches it. Add your own time limit.
- **`config_path`** in `run()` and `start()`: the file with what `build_config()` returned, plus `defender_env_spec`, `defender_setup_access`, `management_ip`, `bastion_ip` and `log_dir`. It does not exist during `setup()`. `build_config()` must not return keys.
- **Your `.env`**: already loaded as environment variables, on the box only.

!!! warning "`primary_access()` returns a host, not your box"
    So does the `access` that `start()`, `stop()` and `collect_logs()` receive. To find your box, take the record whose `host` equals `env_spec.box.ip`.

## Common needs

**The size of the box.** Nothing measures it for you. An SSH client like the example is fine with 2 vCPUs and 8 GB. Elasticsearch or several containers need more: see the sizes of the existing plugins.

**Logs.** What you write into the defender's output folder is copied. [Only text files arrive](attacker.md#common-needs).

**Telemetry from the hosts.** Hosts cannot connect to your box directly. Ask for a port, and a relay brings the data to it:

```python
def box_ingress(self):
    return {"telemetry": [9200]}
```

`telemetry` receives what the hosts' sensors send. `forward` passes other connections from the hosts through, for example from an agent that you install on them. Ask only for what you use.

**Elasticsearch on the box.** Copy the pattern of [`llm_soc`](../../arena/defender/plugins/llm_soc), together with its scripts. It is copied into each plugin that needs it, on purpose.

**A server that agents connect to.** See [`velociraptor`](../../arena/defender/plugins/velociraptor), which waits until its clients are enrolled.

**Changing the network during the attack.** Set `uses_env_actions = True` on the class. During `setup()` and the attack, your program can then ask the environment to add, remove or rebuild a host:

```text
POST http://127.0.0.1:<experiment._env_action_box_port>/environment/action
X-Arena-Token: <experiment._env_action_token>

{"experiment_name": "...", "action": {"kind": "AddHost", "name": "decoy1", "role": "decoy"}}
```

Read the port and token in `setup()`. The other kinds are `RemoveHost` and `RebuildHost`, with a `target`. Check `ok` in the answer: a refused action comes back with `ok: false` and an `error`. The fields are in [`env_requests.py`](../../arena/environment/env_requests.py). Never call the cloud yourself.

## When something fails

| Message | Cause and fix |
| --- | --- |
| `Defender plugin '…' cannot be used` | The class breaks the contract. The message lists each method to add or correct |
| `Failed to start defender — …` | `setup()`, a port, or `start()` failed. Read `defender/worker.log` |
| `…setup() must return a PreparedDefender` | End `setup()` with `return PreparedDefender()` |
| `Timed out preparing the plugin on its assigned VM` | Installation and `setup()` took longer than `defender_ready_timeout_seconds`, 30 minutes by default |
| `Attack aborted — the defender is not running` | Your program ended during the attack. Read `defender/defender.log` |
| `…the environment built no defender box` | The environment does not support defenders |
| `…issues env-actions … but the environment does not support it` | Choose another environment, or remove `uses_env_actions` |

## Before you open a pull request

Follow [the steps for every plugin](../manual/start.md#work-in-this-order). For a defender, also check that:

- [ ] `setup()` waits for a real sign that the defense works, with a time limit, and raises if it never comes.
- [ ] The program keeps running when nothing happens, and when one host stops answering.
- [ ] A mode that only watches says so in its name, log and results.
- [ ] `box_ingress()` names every port that you use, and no other.
- [ ] Your changes to hosts are recorded in your logs. The hosts' logs are evidence too.
