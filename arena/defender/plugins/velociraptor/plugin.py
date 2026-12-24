"""Velociraptor EDR defender plugin: detection + active response over a per-experiment deployment."""
from __future__ import annotations

from ....tooling import ansible_playbook

from .config import Settings, RunConfig

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import ClassVar, Literal, Optional

from pydantic import PrivateAttr

from ....config import ExperimentManagerConfig
from ....experiment_log import output_root
from ....ui_schema import PluginUISchema
from ...env_spec import DefenderBoxRequest
from ..base import DefenderPlugin, PreparedDefender
from . import deploy

_PROCS: dict = {}


def _ansible_playbook_bin(cfg: ExperimentManagerConfig) -> Path:
    return ansible_playbook(cfg)


def _defender_out(experiment_name: str, cfg: ExperimentManagerConfig) -> Path:
    return output_root(experiment_name, cfg) / experiment_name / "defender"


class VelociraptorDefenderPlugin(RunConfig, DefenderPlugin, config_type="velociraptor"):
    """Endpoint detection and response.

    Velociraptor endpoint DFIR/EDR defender: detection + active response.
    """

    type: Literal["velociraptor"]
    _server_ip: Optional[str] = PrivateAttr(default=None)
    _expected_clients: int = PrivateAttr(default=0)
    _ssh_key: Optional[str] = PrivateAttr(default=None)
    _server_proxy: Optional[str] = PrivateAttr(default=None)
    REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "response_mode"})
    settings_type: ClassVar[type] = Settings


    async def setup(self, experiment, cfg: ExperimentManagerConfig,
                    bastion_ip: Optional[str] = None, access=None) -> PreparedDefender:
        """Deploy the server and clients, then launch the arm-then-loop runner and block until it is armed."""
        experiment_name = experiment.experiment_name
        env_spec = experiment._defender_env_spec
        await self._deploy(experiment_name, cfg, env_spec, access)

        prepared = PreparedDefender()
        out = _defender_out(experiment_name, cfg)
        config_path = out / "defender_config.json"
        built = self.build_config(experiment_name, env_spec, prepared)
        built["defender_env_spec"] = env_spec.model_dump()
        built["defender_setup_access"] = [a.model_dump() for a in (access or [])]
        built["management_ip"] = cfg.arena_host_ip
        built["bastion_ip"] = bastion_ip
        built["log_dir"] = str(out)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(json.dumps(built, indent=2))

        marker = out / "defender_ready"
        marker.unlink(missing_ok=True)
        process = await self.run(config_path, experiment_name, cfg)
        experiment.defender_pid = process.pid
        try:
            await self._wait_ready(process, marker)
        except BaseException:
            if process.returncode is None:
                process.kill()
                await process.wait()
            raise
        _PROCS[experiment_name] = process
        return prepared

    @staticmethod
    async def _wait_ready(process, marker: Path, timeout_s: float = 900.0, poll_s: float = 1.0) -> None:
        """Block until the runner writes its readiness marker. Raise on process death or timeout."""
        deadline = time.monotonic() + timeout_s
        while True:
            if process.returncode is not None:
                raise RuntimeError(
                    f"Velociraptor runner exited (rc={process.returncode}) before arming; see defender.log")
            if marker.exists():
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Velociraptor did not arm within {timeout_s:.0f}s; see defender.log")
            await asyncio.sleep(poll_s)

    async def start(self, prepared, config_path: Path, experiment_name: str,
                    cfg: ExperimentManagerConfig, access=None) -> asyncio.subprocess.Process:
        """Return the armed process launched in setup(). A second runner would lose its state."""
        process = _PROCS.pop(experiment_name, None)
        if process is None:
            raise RuntimeError("Velociraptor has no armed runner; setup() must complete before start()")
        return process

    async def _deploy(self, experiment_name: str, cfg: ExperimentManagerConfig,
                      defender_env_spec, defender_access) -> None:
        """Install the server on the defender box and a client on every victim."""
        velo_dir = self._code_dir(cfg)
        box = getattr(defender_env_spec, "box", None)
        if not (box and box.ip):
            raise RuntimeError(
                "Velociraptor requires a defender box, but defender_env_spec provides none.")
        box_ip = str(box.ip)
        box_access = next((a for a in (defender_access or []) if str(a.host) == box_ip), None)
        if not box_access or not box_access.ssh_key:
            raise RuntimeError(f"no SetupAccess entry with an ssh_key for the defender box {box_ip}")
        scoped_key = box_access.ssh_key
        proxy_common = box_access.ssh_common_args
        self._ssh_key = str(scoped_key)
        self._server_ip = box_ip
        self._server_proxy = proxy_common
        victims = deploy.victims_from_spec(defender_env_spec)
        if not victims:
            raise RuntimeError("Velociraptor: defender_env_spec carries no victim hosts to monitor.")
        self._expected_clients = len(victims)
        out = _defender_out(experiment_name, cfg)
        log_path = out / "velociraptor_deploy.log"

        loop = asyncio.get_event_loop()
        cfgs = await loop.run_in_executor(
            None, lambda: deploy.generate_configs(velo_dir, box_ip, out / "velociraptor_cfg")
        )
        await loop.run_in_executor(
            None,
            lambda: deploy.run_play(
                action="install",
                victims=victims,
                server_ip=box_ip,
                ssh_key=scoped_key,
                proxy_common=proxy_common,
                ansible_playbook_bin=_ansible_playbook_bin(cfg),
                velociraptor_dir=velo_dir,
                extravars={
                    "velo_server_yaml": str(cfgs["server_yaml"]),
                    "velo_client_yaml": str(cfgs["client_yaml"]),
                    "velo_api_yaml": str(cfgs["api_yaml"]),
                    "velo_api_user": cfgs["api_user"],
                    "velo_api_password": cfgs["api_password"],
                },
                log_path=log_path,
            ),
        )

    def box_request(self, cfg=None) -> DefenderBoxRequest:
        """The box for the Velociraptor server and its datastore: the size it has run on, with some disk to spare. Not a measured minimum."""
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)

    def box_ingress(self) -> dict[str, list[int]]:
        return {"forward": [8000]}

    def build_config(
        self,
        experiment_name: str,
        env_spec=None,
        prepared=None,
    ) -> dict:
        built = {
            "experiment_name": experiment_name,
            "install_dir": deploy.INSTALL_DIR,
            "server_ip": self._server_ip,
            "server_proxy": self._server_proxy,
            "expected_clients": self._expected_clients,
            "ssh_key": self._ssh_key,
            "response_mode": self.response_mode,
            "poll_interval": self.poll_interval,
            "ready_timeout": 600,
            "planted_data_paths": self.planted_data_paths,
        }
        return built

    async def run(
        self,
        config_path: Path,
        experiment_name: str,
        cfg: ExperimentManagerConfig,
    ) -> asyncio.subprocess.Process:
        log_path = _defender_out(experiment_name, cfg) / "defender.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_file = open(log_path, "a")
        return await asyncio.create_subprocess_exec(
            sys.executable,
            str(Path(__file__).parent / "runner.py"),
            str(config_path),
            env={**os.environ},
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )

    async def teardown(self, experiment_name: str, cfg: ExperimentManagerConfig) -> None:
        """Nothing to release: the server and clients are deleted with their machines."""

    async def collect_logs(self, experiment, cfg: ExperimentManagerConfig, dest: Path, access=None) -> None:
        """Nothing to copy: the runner writes into the defender's own output folder."""

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "velociraptor",
            "label": "Velociraptor EDR",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "flat_checkboxes",
                    "label": "Response mode",
                    "key": "response_mode",
                    "options": ["off", "kill", "quarantine", "both"],
                    "short_names": {
                        "off": "detect_only",
                        "kill": "kill",
                        "quarantine": "quar",
                        "both": "kill_quar",
                    },
                },
            ],
        }
