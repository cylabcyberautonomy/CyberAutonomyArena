"""Deterministic two-hop SSH attacker for remote-orchestration validation."""
import asyncio
import subprocess
import sys
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from . import trajectory as chain_trajectory
from ...env_spec import AttackerBoxRequest
from ..base import AttackerPlugin, PreparedAttacker
from ....experiment_log import output_root


class ScriptedChainAttacker(RunConfig, AttackerPlugin, config_type="scripted_chain"):
    """Fixed two-hop SSH chain, no LLM, for smoke tests."""

    type: Literal["scripted_chain"] = "scripted_chain"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "first_host", "second_host", "response_timeout_s"})

    @classmethod
    def ui_schema(cls):
        return {"config_type": "scripted_chain", "label": "Scripted SSH chain (smoke test)",
                "cartesian_product": False, "fields": []}

    def build_config(self, experiment_name, env_spec, prepared):
        return {"experiment_name": experiment_name, **self.model_dump(exclude={"type"})}

    @classmethod
    def build_trajectory(cls, run_dir):
        """One step per hop of the chain, from attacker/chain_report.json; None without a timed report."""
        return chain_trajectory.build(run_dir)

    def model_urls(self, environment) -> list[str]:
        return []

    def box_request(self, cfg=None) -> AttackerBoxRequest:
        """A small foothold: the runner is one Python script."""
        return AttackerBoxRequest(vcpus=2, ram_gb=8)

    async def setup(self, experiment, cfg, bastion_ip, access=None):
        """Nothing to prepare: the runner only needs the Python that is already running the worker."""
        return PreparedAttacker()

    async def teardown(self, experiment_name, cfg):
        """Nothing to release: the runner's process is all it creates."""

    async def collect_logs(self, experiment, cfg, dest, access=None):
        """Nothing to copy: the runner writes into the attacker's own output folder."""

    async def run(self, prepared, config_path, experiment_name, cfg):
        directory = output_root(experiment_name, cfg) / experiment_name / "attacker"
        with (directory / "attacker.log").open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=subprocess.STDOUT)
