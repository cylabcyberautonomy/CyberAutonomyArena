"""Deterministic two-hop SSH attacker for remote-orchestration validation."""
import asyncio
import subprocess
import sys
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from . import trajectory as chain_trajectory
from ..base import AttackerPlugin
from ....experiment_log import output_root


class ScriptedChainAttacker(RunConfig, AttackerPlugin, config_type="scripted_chain"):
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

    async def run(self, prepared, config_path, experiment_name, cfg):
        directory = output_root(experiment_name, cfg) / experiment_name / "attacker"
        with (directory / "attacker.log").open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=subprocess.STDOUT)
