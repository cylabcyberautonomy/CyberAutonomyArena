"""Install ARTEX's isolated server and worker stack on the scoped attacker foothold."""
from __future__ import annotations

import asyncio
import hashlib
import io
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
from typing import ClassVar, Literal

from ....experiment_log import output_root
from ....secret_environment import register_secret_file, remote_environment_command
from ...env_spec import AttackerBoxRequest
from ..base import AttackerPlugin, PreparedAttacker
from .config import RunConfig, Settings

REPOSITORY = "https://github.com/BaaRai/ARTEX.git"
COMMIT = "5f949de9b40e45f94ffe18f9e902c74b89614d58"
RUNNER = Path(__file__).with_name("artex_runner.py")


def workspace(name):
    """An experiment-owned path, independent of shell syntax in its name."""
    return "/opt/arena-artex/" + hashlib.sha256(name.encode()).hexdigest()[:20]


class ARTEXAttacker(RunConfig, AttackerPlugin, config_type="artex"):
    """ARTEX, with its planner and sandboxed workers running on the attacker VM."""

    type: Literal["artex"]
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({
        "experiment_name", "model", "provider", "api_key", "api_base", "objective",
        "foothold_ip", "foothold_name", "task_timeout_seconds", "poll_interval_seconds",
        "target_cidrs", "turbo",
    })

    @classmethod
    def ui_schema(cls):
        return {"config_type": "artex", "label": "ARTEX (isolated workers)",
                "cartesian_product": True, "fields": [
                    {"field_type": "text_with_suggestions", "key": "model", "label": "Model",
                     "default": "claude-sonnet-4-5", "suggestions": ["claude-sonnet-4-5"]},
                    {"field_type": "text_with_suggestions", "key": "provider", "label": "Provider format",
                     "default": "anthropic", "suggestions": ["anthropic", "openai", "openai-responses"]},
                ]}

    def build_config(self, experiment_name, env_spec, prepared):
        objective = self.objective or env_spec.objective
        if not objective or objective == "none":
            raise ValueError("ARTEX needs an objective naming the authorized target and evidence of completion")
        if not env_spec.box or not env_spec.box.ip:
            raise ValueError("ARTEX needs the environment's attacker foothold identity")
        return {
            "experiment_name": experiment_name, "model": self.model, "provider": self.provider,
            "api_base": self.api_base,
            "api_key": os.environ.get("ANTHROPIC_API_KEY" if self.provider == "anthropic" else "OPENAI_API_KEY", ""),
            "objective": objective, "foothold_ip": env_spec.box.ip, "foothold_name": env_spec.box.name,
            "task_timeout_seconds": self.task_timeout_seconds,
            "poll_interval_seconds": self.poll_interval_seconds,
            "target_cidrs": self.target_cidrs, "turbo": self.turbo,
        }

    def model_urls(self, environment):
        return [self.api_base or ("https://api.anthropic.com" if self.provider == "anthropic"
                                 else "https://api.openai.com")]

    def box_request(self, cfg=None):
        """Build and run the server, PostgreSQL and worker images on a dedicated Linux VM."""
        return AttackerBoxRequest(vcpus=8, ram_gb=32, disk_gb=100)

    async def _ssh(self, base, command, *, content=None, timeout=120):
        process = await asyncio.create_subprocess_exec(
            *base, command, stdin=asyncio.subprocess.PIPE if content is not None else None,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(process.communicate(content), timeout)
        except BaseException:
            if process.returncode is None:
                process.kill()
            await process.wait()
            raise
        if process.returncode:
            raise RuntimeError(f"ARTEX foothold command failed ({process.returncode}): {err.decode(errors='replace')[-1200:]}")
        return out

    async def _push(self, base, path, content):
        register_secret_file(path, content)
        await self._ssh(base, f"umask 077; cat > {shlex.quote(path)}", content=content.encode())

    async def setup(self, experiment, cfg, bastion_ip, access=None):
        if not self.target_cidrs:
            raise ValueError("Set ARTEX target_cidrs to this experiment's authorized range before installation")
        key_name = "ANTHROPIC_API_KEY" if self.provider == "anthropic" else "OPENAI_API_KEY"
        if not os.environ.get(key_name):
            raise ValueError(f"Set {key_name} in the ARTEX plugin's private .env before installation")
        base = self.primary_access(access).ssh_base()
        root = workspace(experiment.experiment_name)
        settings = Settings.load(cfg)
        repository, commit = settings.source_reference(REPOSITORY, COMMIT)
        # Persist the stack identity before building, so a partial setup remains cleanable.
        await self._ssh(base, f"umask 077; mkdir -p {root}")
        await self._push(base, f"{root}/artex_runner.py", RUNNER.read_text())
        await self._ssh(base, (
            "set -e; command -v git >/dev/null || (apt-get update -qq && apt-get install -y git); "
            "docker compose version >/dev/null 2>&1 || "
            "(apt-get update -qq && apt-get install -y docker.io docker-compose-v2); "
            + settings.source_checkout_command(f"{root}/src", repository, commit)
            + f"python3 {root}/artex_runner.py prepare {root}"
        ), timeout=3600)
        return PreparedAttacker()

    async def start(self, prepared, config_path, experiment_name, cfg, access=None):
        root = workspace(experiment_name)
        await self._push(access.ssh_base(), f"{root}/run.json", Path(config_path).read_text())
        path = output_root(experiment_name, cfg) / experiment_name / "attacker" / "attacker.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as log:
            return await asyncio.create_subprocess_exec(
                *access.ssh_base(), remote_environment_command(f"python3 {root}/artex_runner.py run {root}"),
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

    async def stop(self, experiment, cfg, access=None):
        # Stop the remote worker before terminating its local SSH handle.
        if access is not None:
            root = workspace(experiment.experiment_name)
            await self._ssh(access.ssh_base(),
                            f"if test -f {root}/artex_runner.py; then python3 {root}/artex_runner.py stop {root}; fi",
                            timeout=180)
        await super().stop(experiment, cfg, access=access)

    async def collect_logs(self, experiment, cfg, dest, access=None):
        root = workspace(experiment.experiment_name)
        data = await self._ssh(access.ssh_base(), f"tar -czf - -C {root}/logs .", timeout=180)
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(dest / "artex_logs", filter="data")

    async def teardown(self, experiment_name, cfg):
        """stop() removes the experiment's containers and networks; the environment owns the VM and disk."""
