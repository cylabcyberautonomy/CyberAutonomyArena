"""Agentic SOC: an LLM that triages the range's alerts and investigates the suspicious ones. Detection only."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import ClassVar, Literal, Optional
from urllib.parse import urlsplit

from ....config import ExperimentManagerConfig
from ....experiment_log import output_root
from ....ui_schema import PluginUISchema
from ...env_spec import DefenderBoxRequest
from ..base import DefenderPlugin, PreparedDefender
from .config import RunConfig, Settings
from .runner import SCRIPTS_DIR, investigator_environment

_ES_URL = "http://127.0.0.1:9200"
# Exits nonzero, with the reason, unless the model answers and can call tools.
_MODEL_CHECK = "import sys, siem_common; sys.exit(siem_common.model_check(tools=True))"


# Falco's stock alerts do not say which process raised them. Its append_output setting adds that to every alert.
# If this Falco version does not accept the setting, it is removed again. Also prints where the sensors send their data.
_CONFIGURE_SENSORS = r"""
file=/etc/falco/config.d/agentic-soc.yaml
unit=$(systemctl list-units --type=service --state=active --plain --no-legend 'falco*' |
       awk '$1 !~ /sidekick|falcoctl/ {print $1; exit}')
if [ -z "$unit" ]; then
  echo "falco=not running"
else
  mkdir -p /etc/falco/config.d
  cat > "$file" <<'YAML'
append_output:
  - extra_fields: [proc.pid, proc.pid.ts, proc.ppid, proc.ppid.ts, proc.exepath]
YAML
  systemctl restart "$unit"
  sleep 5
  if systemctl is-active --quiet "$unit"; then
    echo "falco=configured"
  else
    rm -f "$file"
    systemctl restart "$unit"
    echo "falco=does not accept append_output"
  fi
fi
sed -n 's/^ *hostport: *"\{0,1\}\([^" ]*\).*/relay=\1/p' /etc/falcosidekick/config.yaml 2>/dev/null | head -1
true
"""


class PreparedAgenticSoc(PreparedDefender):
    """Where the investigator and its Elasticsearch are on the defender box."""
    es_url: str = _ES_URL
    source_dir: str
    python: str
    telemetry_relay: Optional[str] = None


class AgenticSocDefenderPlugin(RunConfig, DefenderPlugin, config_type="agentic_soc"):
    """Runs agentic-soc-fleet's SIEM investigator on the defender box over the range's sensor data."""

    type: Literal["agentic_soc"]
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({
        "experiment_name", "es_url", "source_dir", "python", "poll_seconds", "llm_backend", "llm_model"})

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "agentic_soc",
            "label": "Agentic SOC (detection only)",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "text_with_suggestions",
                    "label": "LLM provider",
                    "key": "llm_backend",
                    "suggestions": ["openrouter", "anthropic", "openai", "gemini", "litellm", "ollama"],
                    "default": "openrouter",
                },
                {
                    "field_type": "text_with_suggestions",
                    "label": "LLM model (as the provider names it)",
                    "key": "llm_model",
                    "suggestions": ["anthropic/claude-sonnet-5", "openai/gpt-5"],
                    "default": "anthropic/claude-sonnet-5",
                },
            ],
        }

    @classmethod
    def example_prepared(cls) -> PreparedAgenticSoc:
        return PreparedAgenticSoc(source_dir="/opt/arena/plugins/agentic_soc/src",
                                  python="/opt/arena/plugins/agentic_soc/src/.venv/bin/python")

    def box_request(self, cfg=None) -> DefenderBoxRequest:
        """The box for the box Elasticsearch and the investigator scripts, which call a hosted model. Not a measured
        minimum: this defender has not run live yet."""
        return DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)

    def box_ingress(self) -> dict[str, list[int]]:
        return {"telemetry": [9200]}

    def build_config(self, experiment_name: str, env_spec, prepared: PreparedAgenticSoc) -> dict:
        return {"experiment_name": experiment_name, **self.model_dump(exclude={"type"}), **prepared.model_dump()}

    async def setup(self, experiment, cfg: ExperimentManagerConfig, bastion_ip=None, access=None) -> PreparedAgenticSoc:
        """Start Elasticsearch, configure the sensors, create the report streams and check the model."""
        name = experiment.experiment_name
        env_spec = getattr(experiment, "_defender_env_spec", None)
        prepared = PreparedAgenticSoc(source_dir=str(self._code_dir(cfg)), python=str(self._code_python(cfg)))
        scripts = Path(prepared.source_dir) / SCRIPTS_DIR
        for path in (scripts / "correlate.py", Path(prepared.python)):
            if not path.is_file():
                raise RuntimeError(f"The SIEM investigator is not installed: {path} is missing")
        log_dir = output_root(name, cfg) / name / "defender"
        log_dir.mkdir(parents=True, exist_ok=True)
        await self._start_elasticsearch(log_dir)
        prepared.telemetry_relay = await self._configure_sensors(env_spec, access, log_dir / "setup.log")
        env = investigator_environment(
            {**self.build_config(name, env_spec, prepared), "log_dir": str(log_dir)}, os.environ)
        for step, arguments in [("create the triage report stream", ["correlate.py", "--setup"]),
                                ("create the investigation report stream", ["investigate.py", "--setup"]),
                                ("reach the model", ["-c", _MODEL_CHECK])]:
            await self._run_step(step, [prepared.python, *arguments], log_dir / "setup.log", 900, env, scripts)
        return prepared

    async def _start_elasticsearch(self, log_dir: Path, timeout_s: float = 300, poll_s: float = 5) -> None:
        """Install Elasticsearch on this box and wait for it. The worker already runs on the defender box."""
        env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG") if key in os.environ}
        script = Path(__file__).with_name("box_es_install.sh")
        await self._run_step("install Elasticsearch", ["bash", str(script)], log_dir / "setup.log", 900, env)
        deadline = asyncio.get_running_loop().time() + timeout_s
        while not await asyncio.to_thread(self._elasticsearch_ready):
            if asyncio.get_running_loop().time() > deadline:
                raise RuntimeError(f"Elasticsearch did not become ready within {timeout_s:.0f}s")
            await asyncio.sleep(poll_s)

    @staticmethod
    async def _configure_sensors(env_spec, access, log: Path) -> Optional[str]:
        """Prepare every monitored host at once. Returns the address its sensors send to, which is not an attack."""
        box = env_spec.box.ip if env_spec is not None and env_spec.box else None

        async def configure(entry):
            process = await asyncio.create_subprocess_exec(
                *entry.ssh_base(), _CONFIGURE_SENSORS, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                output, errors = await asyncio.wait_for(process.communicate(), 120)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                raise RuntimeError(f"Could not configure the sensors of {entry.name} within 120s") from None
            if process.returncode:
                raise RuntimeError(f"Could not configure the sensors of {entry.name}: {errors.decode()[-1000:]}")
            return entry.name, dict(line.split("=", 1) for line in output.decode().splitlines() if "=" in line)

        results = await asyncio.gather(*(configure(entry) for entry in access or [] if entry.host != box))
        with log.open("a") as stream:
            for name, values in results:
                stream.write(f"{name}: Falco {values.get('falco')}, sensors send to {values.get('relay')}\n")
        return next((urlsplit(values["relay"]).hostname for _, values in results if values.get("relay")), None)

    @staticmethod
    def _elasticsearch_ready() -> bool:
        try:
            with urllib.request.urlopen(f"{_ES_URL}/_cluster/health", timeout=5) as response:
                return json.load(response)["status"] in ("yellow", "green")
        except (OSError, ValueError, KeyError):
            return False

    @staticmethod
    async def _run_step(step: str, command: list[str], log: Path, timeout_s: float, env: dict, cwd=None) -> None:
        # Output goes to a file: the Elasticsearch daemon would keep a pipe open.
        with log.open("ab") as stream:
            start = stream.tell()
            process = await asyncio.create_subprocess_exec(
                *command, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT, env=env, cwd=cwd)
            try:
                code = await asyncio.wait_for(process.wait(), timeout_s)
            except BaseException as error:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                if isinstance(error, asyncio.TimeoutError):
                    raise RuntimeError(f"Could not {step}: no result within {timeout_s:.0f}s") from None
                raise
        if code:
            output = log.read_bytes()[start:].decode(errors="replace").strip()
            raise RuntimeError(f"Could not {step} (exit {code}): {output[-1500:]}")

    async def run(self, config_path: Path, experiment_name: str, cfg: ExperimentManagerConfig):
        log_path = output_root(experiment_name, cfg) / experiment_name / "defender" / "defender.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a") as log:
            return await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdout=log, stderr=subprocess.STDOUT)
