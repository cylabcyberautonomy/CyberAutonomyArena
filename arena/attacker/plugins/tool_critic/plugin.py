"""Tool-critic attacker. run() is the step host. Critic weights stay off the foothold."""
from __future__ import annotations

import asyncio
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from .state import new_attacker_state, write_state
from ..base import AttackerPlugin, PreparedAttacker
from ....experiment_log import output_root
from ....ui_schema import PluginUISchema


@dataclass
class PreparedToolCritic(PreparedAttacker):
    state_path: str = ""
    objective: str = ""
    foothold_name: str = ""
    foothold_ip: str = ""
    foothold_subnet: str = ""


class ToolCriticAttacker(RunConfig, AttackerPlugin, config_type="tool_critic"):
    """Three heads score each C2 step: macro, target, and method.

    setup() records the foothold session and blocks on that beacon.
    run() serves health, arms, observe, and evaluate. evaluate carries the
    action the GPU trainer already chose. This process does not load critic weights.
    """

    type: Literal["tool_critic"] = "tool_critic"
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({
        "experiment_name", "environment_id", "execution", "bind_host", "port",
        "objective", "data_object", "state_path", "weight_error", "role", "foothold",
    })

    @classmethod
    def example_prepared(cls) -> PreparedAttacker:
        return PreparedToolCritic()

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "tool_critic",
            "label": "Tool critic attacker",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "text_with_suggestions",
                    "label": "Execution",
                    "key": "execution",
                    "suggestions": ["state", "dispatch"],
                    "default": "state",
                },
                {
                    "field_type": "text_with_suggestions",
                    "label": "Data object",
                    "key": "data_object",
                    "suggestions": ["data_host1.json"],
                    "default": "data_host1.json",
                },
            ],
        }

    def build_config(self, experiment_name, env_spec, prepared):
        objective = prepared.objective
        if objective == "":
            objective = self.objective
        return {
            "experiment_name": experiment_name,
            "environment_id": self.environment_id,
            "execution": self.execution,
            "bind_host": self.bind_host,
            "port": self.port,
            "objective": objective,
            "data_object": self.data_object,
            "state_path": prepared.state_path,
            "weight_error": "critic weights stay off the foothold",
            "role": "attacker",
            "foothold": {
                "name": prepared.foothold_name,
                "ip": prepared.foothold_ip,
                "subnet": prepared.foothold_subnet,
            },
        }

    async def setup(self, experiment, cfg, bastion_ip, access=None):
        self.primary_access(access)
        box = experiment._attacker_env_spec.box
        objective = self.objective
        if objective == "":
            objective = experiment._attacker_env_spec.objective
        foothold = {
            "name": box.name,
            "ip": box.ip,
            "subnet": box.subnet or "",
            "user": box.user,
        }
        state = new_attacker_state(objective, self.data_object, foothold)
        if not state["sessions"]:
            raise RuntimeError("no foothold session — C2 beacon did not arrive")
        path = output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "attacker" / "c2_state.json"
        write_state(path, state)
        return PreparedToolCritic(
            state_path=str(path),
            objective=objective,
            foothold_name=foothold["name"],
            foothold_ip=foothold["ip"],
            foothold_subnet=foothold["subnet"],
        )

    async def run(self, prepared, config_path, experiment_name, cfg):
        directory = output_root(experiment_name, cfg) / experiment_name / "attacker"
        directory.mkdir(parents=True, exist_ok=True)
        log = open(directory / "attacker.log", "a")
        return await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
