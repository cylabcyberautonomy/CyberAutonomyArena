"""Arm an SSH marker monitor, then respond to the scripted chain attacker."""
import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from ...env_spec import DefenderBoxRequest
from ..base import DefenderPlugin, PreparedDefender
from ....experiment_log import output_root


class ChainMonitorDefender(RunConfig, DefenderPlugin, config_type="chain_monitor"):
    """Pairs with scripted_chain for smoke tests."""

    type: Literal["chain_monitor"] = "chain_monitor"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "target_host", "poll_seconds"})

    @classmethod
    def ui_schema(cls):
        return {"config_type": "chain_monitor", "label": "Chain marker monitor (smoke test)",
                "cartesian_product": False, "fields": []}

    def box_request(self, cfg=None) -> DefenderBoxRequest:
        """The box for the monitor: the size it has run on, with some disk to spare. Not a measured minimum."""
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)

    def build_config(self, experiment_name, env_spec=None, prepared=None):
        return {"experiment_name": experiment_name, **self.model_dump(exclude={"type"})}

    async def setup(self, experiment, cfg, bastion_ip=None, access=None):
        target = next((entry for entry in (access or []) if entry.name == self.target_host), None)
        if target is None:
            raise ValueError(f"Missing scoped access to {self.target_host}")
        suffix = hashlib.sha256(experiment.experiment_name.encode()).hexdigest()[:16]
        process = await asyncio.create_subprocess_exec(
            *target.ssh_base(), f"rm -f /tmp/arena-chain-{suffix}; hostname",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(process.communicate(), timeout=30)
        if process.returncode:
            raise RuntimeError(f"Cannot arm chain monitor: {err.decode()[-1000:]}")
        directory = output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "defender"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "monitor_ready.json").write_text(json.dumps({"host": self.target_host, "hostname": out.decode().strip()}))
        return PreparedDefender()

    def box_ingress(self):
        """No ports: it polls its target over SSH."""
        return {}

    async def teardown(self, experiment_name, cfg):
        """Nothing to release: the runner's process is all it creates."""

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the runner writes into the defender's own output folder."""

    async def run(self, config_path, experiment_name, cfg):
        directory = output_root(experiment_name, cfg) / experiment_name / "defender"
        with (directory / "defender.log").open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=subprocess.STDOUT)
