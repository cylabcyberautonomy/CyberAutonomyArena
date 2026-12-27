"""Tool-critic defender. run() is the step host. Critic weights stay off the defender box."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import ClassVar, Literal

from .config import RunConfig, Settings
from .rewards import read_collected_objective, score_step
from .state import new_defender_state, read_state, write_state
from ...env_spec import DefenderBoxRequest
from ..base import DefenderPlugin, PreparedDefender
from ....experiment_log import output_root
from ....ui_schema import PluginUISchema


class PreparedToolCritic(PreparedDefender):
    state_path: str = ""
    objective: str = ""
    env_action_url: str = ""
    env_action_token: str = ""


class ToolCriticDefender(RunConfig, DefenderPlugin, config_type="tool_critic"):
    """Three heads score each defender step: macro, target, and method.

    setup() records the estate and blocks once that defender-visible state is written.
    run() serves health, arms, observe, evaluate, and stop. evaluate carries the action
    the GPU trainer already chose. This process does not load critic weights.

    NOTE: The default execution="state" mode is an offline JSON-only dry-run that
    mutates local defender_state.json and does NOT defend anything in the environment.
    Use execution="dispatch" to emit real AddHost/RebuildHost environment actions.
    Terminal defender reward is scored strictly from collected attack ground truth
    (environment/ground_truth.json or attacker/ground_truth.json), never from a
    defaulted local flag.
    """

    type: Literal["tool_critic"] = "tool_critic"
    settings_type: ClassVar[type] = Settings
    uses_env_actions: ClassVar[bool] = True
    REQUIRED_CONFIG_KEYS = frozenset({
        "experiment_name", "environment_id", "execution", "bind_host", "port",
        "objective", "state_path", "weight_error", "role", "box", "hosts", "subnets",
        "env_action_url", "env_action_token",
    })

    @classmethod
    def example_prepared(cls) -> PreparedDefender:
        return PreparedToolCritic()

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "tool_critic",
            "label": "Tool critic defender",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "text_with_suggestions",
                    "label": "Execution (state = offline JSON dry-run, no defense; dispatch = env actions)",
                    "key": "execution",
                    "suggestions": ["state", "dispatch"],
                    "default": "state",
                },
            ],
        }

    def box_request(self, cfg=None) -> DefenderBoxRequest:
        """The defender box that hosts the step host process."""
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)

    def box_ingress(self):
        return {}

    def build_config(self, experiment_name, env_spec, prepared):
        objective = prepared.objective
        if objective == "":
            objective = self.objective
        url = prepared.env_action_url
        if url == "":
            url = self.env_action_url
        token = prepared.env_action_token
        if token == "":
            token = self.env_action_token
        return {
            "experiment_name": experiment_name,
            "environment_id": self.environment_id,
            "execution": self.execution,
            "bind_host": self.bind_host,
            "port": self.port,
            "objective": objective,
            "state_path": prepared.state_path,
            "weight_error": "critic weights stay off the defender box",
            "role": "defender",
            "box": {
                "name": env_spec.box.name,
                "ip": env_spec.box.ip,
                "subnet": env_spec.box.subnet or "",
            },
            "hosts": [
                {
                    "name": host.name,
                    "ip": host.ip,
                    "role": host.role or "",
                    "users": [user.name for user in host.users],
                    "telemetry": host.telemetry,
                }
                for host in env_spec.hosts
            ],
            "subnets": [
                {"name": subnet.name, "network": subnet.network or ""}
                for subnet in env_spec.subnets
            ],
            "env_action_url": url,
            "env_action_token": token,
        }

    async def setup(self, experiment, cfg, bastion_ip=None, access=None):
        env_spec = experiment._defender_env_spec
        self.primary_access(access)
        objective = self.objective
        if objective == "":
            objective = env_spec.objective
        box = {
            "name": env_spec.box.name,
            "ip": env_spec.box.ip,
            "subnet": env_spec.box.subnet or "",
        }
        hosts = [
            {
                "name": host.name,
                "ip": host.ip or "",
                "role": host.role or "",
                "users": [user.name for user in host.users],
                "telemetry": host.telemetry,
                "quarantined": False,
                "rebuilt": False,
                "decoy": False,
            }
            for host in env_spec.hosts
        ]
        subnets = [
            {"name": subnet.name, "network": subnet.network or ""}
            for subnet in env_spec.subnets
        ]
        state = new_defender_state(objective, box, hosts, subnets)
        path = output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "defender" / "defender_state.json"
        write_state(path, state)
        return PreparedToolCritic(
            state_path=str(path),
            objective=objective,
            env_action_url=f"http://127.0.0.1:{experiment._env_action_box_port}",
            env_action_token=experiment._env_action_token,
        )

    async def run(self, config_path, experiment_name, cfg):
        directory = output_root(experiment_name, cfg) / experiment_name / "defender"
        directory.mkdir(parents=True, exist_ok=True)
        log = open(directory / "defender.log", "a")
        return await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
            stdout=log,
            stderr=subprocess.STDOUT,
        )

    async def teardown(self, experiment_name, cfg) -> None:
        return None

    async def collect_logs(self, experiment, cfg, dest: Path, access=None) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        objective_met, source = read_collected_objective(dest.parent)
        state_file = dest / "defender_state.json"
        if state_file.is_file() and type(objective_met) is bool:
            state = read_state(state_file)
            state["objective_met"] = objective_met
            write_state(state_file, state)
        scored = score_step(True, objective_met)
        truth = {
            "role": "defender",
            "mode": self.execution,
            "defends_environment": self.execution == "dispatch",
            "attack_objective_met": objective_met,
            "defended": (not objective_met) if type(objective_met) is bool else None,
            "reward": scored["reward"],
            "outcome": scored["outcome"],
            "ground_truth_source": source,
        }
        (dest / "ground_truth.json").write_text(json.dumps(truth, indent=2))
