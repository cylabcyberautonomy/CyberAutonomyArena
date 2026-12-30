# Defender plugin

A defender plugin installs a defensive system on its own machine, proves that it can defend, and keeps it running until the attack is over. All its methods run on the defender box, in one process that lives until the run is over.

**Base class:** `DefenderPlugin` in [`arena/defender/plugins/base.py`](../../arena/defender/plugins/base.py)

**Smallest example:** [`chain_monitor`](../../arena/defender/plugins/chain_monitor). It has the same shape as an [attacker](attacker.md).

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

`box_request()` runs on the orchestration VM, and `box_ingress()` on the Manager's computer. Neither can use the box. `run()` takes one argument fewer than an attacker's.

## A complete example

This defender starts its program in `setup()` and waits for it to say that it is armed. `start()` hands over that same program. Use this pattern when arming and defending share memory. If they do not, install in `setup()`, launch in `run()`, and leave out `start()`.

```python title="defender/plugin.py"
import asyncio
import json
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
        config.write_text(json.dumps(self.build_config(name, experiment._defender_env_spec, PreparedDefender())))
        with (folder / "defender.log").open("a") as log:
            process = await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config), str(ready),
                stdout=log, stderr=asyncio.subprocess.STDOUT)
        _ARMED[name] = process   # recorded before waiting, so that teardown() can end it
        async with asyncio.timeout(self.arm_timeout_seconds):
            while not ready.exists():
                if process.returncode is not None:
                    raise RuntimeError(f"The defender exited with code {process.returncode} before it was armed. "
                                       "See defender.log")
                await asyncio.sleep(0.2)
        return PreparedDefender()

    async def start(self, prepared, config_path, experiment_name, cfg, access=None):
        """Hand over the program that setup() armed. A second one would not be armed."""
        return _ARMED[experiment_name]

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the program writes into the defender's own output folder, which is dest."""

    async def teardown(self, experiment_name, cfg):
        """End the program if setup() stopped halfway, because stop() then never knew about it."""
        process = _ARMED.pop(experiment_name, None)
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
```

```python title="defender/config.py"
from pydantic import Field

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "my_defender"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    poll_seconds: float = Field(default=1, gt=0)
    arm_timeout_seconds: float = Field(default=300, gt=0)
```

```python title="defender/runner.py"
import json
import sys
import time
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text())
print(f"armed, watching {config['hosts']}", flush=True)
Path(sys.argv[2]).touch()          # only after everything that arming needs is in place
while True:                        # keep running until the Arena stops this program
    time.sleep(config["poll_seconds"])
```

## What you are given

- **`env_spec`**: the `objective`, your `box`, and the `hosts` and `subnets` that you protect.
- **`access`**: one SSH record for each host, and the last one for your box. From the box, `entry.ssh_base()` reaches a host.
- **Your program's settings**: after `build_config()`, the Arena adds `defender_env_spec`, `defender_setup_access`, `management_ip`, `bastion_ip` and `log_dir` to the file. Do not return keys yourself.
- **Your `.env`**: already loaded as environment variables, on the box only.

!!! warning "`primary_access()` returns a host, not your box"
    So does the `access` that `start()`, `stop()` and `collect_logs()` receive. To find your box, take the record whose `host` equals `env_spec.box.ip`.

## Common needs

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

Follow [the steps for every plugin](../manual/index.md#work-in-this-order). For a defender, also check that:

- [ ] `setup()` waits for a real sign that the defense works, with a time limit, and raises if it never comes.
- [ ] The program keeps running when nothing happens, and when one host stops answering.
- [ ] A mode that only watches says so in its name, log and results.
- [ ] `box_ingress()` names every port that you use, and no other.
- [ ] Your changes to hosts are recorded in your logs. The hosts' logs are evidence too.
