"""Vigil SOC (github.com/Vigil-SOC/vigil): an open-source agentic AI SOC, installed on the defender box.

Vigil works on *findings* from other tools, not raw telemetry, and has no Falco ingestion. So the plugin, which
the arena runs on the defender box, starts the per-experiment Elasticsearch there (the relay's telemetry target,
like the other telemetry defenders), installs Vigil beside it from its checkout, and runs a bridge (`runner.py`)
that turns each new Falco alert into a Vigil finding. Vigil's SOC daemon triages every finding with an LLM,
AutoOps investigates what triage escalates (its agents can query the box Elasticsearch through Vigil's own
Elastic integration), and the bridge writes what Vigil concluded to the defender's log directory.

Vigil proposes response actions as approval requests and executes none on a Linux host. `approvals` decides what
happens to them: "record" (default) leaves them pending, a detection + investigation defender; "always_approve"
makes the runner the analyst and the executor: it approves every request and carries it out on the victims over
SSH with the scoped key (isolate_host, block_ip, block_domain, disable_user, quarantine_file). The model is
reached through OpenRouter: `OPENROUTER_API_KEY` comes from the plugin's `.env` and never enters the runner config.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import ClassVar, Literal, Optional

from ....config import ExperimentManagerConfig
from ....experiment_log import output_root
from ....secret_environment import credential_name, read_env, remember
from ....ui_schema import PluginUISchema
from ..base import DefenderPlugin, PreparedDefender
from .config import RunConfig, Settings

ES_URL = "http://127.0.0.1:9200"
_PROCS: dict = {}  # experiment name -> the runner setup() launched, until start() hands it over
_MODEL_SUGGESTIONS = ["anthropic/claude-haiku-4.5", "anthropic/claude-sonnet-4.5", "openai/gpt-5",
                      "moonshotai/kimi-k2", "qwen/qwen3-235b-a22b-2507"]


class PreparedVigil(PreparedDefender):
    """Where the runner finds the telemetry (the box Elasticsearch and its indices) and the Vigil checkout."""
    es_url: Optional[str] = None
    falco_index: Optional[str] = None
    sysflow_index: Optional[str] = None
    vigil_dir: Optional[str] = None


class VigilDefenderPlugin(RunConfig, DefenderPlugin, config_type="vigil"):
    """Vigil SOC on the defender box: LLM triage and investigation of the estate's Falco alerts."""

    type: Literal["vigil"]
    settings_type: ClassVar[type] = Settings
    REQUIRED_CONFIG_KEYS = frozenset({"experiment_name", "llm_model", "approvals", "min_priority"})

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        return {
            "config_type": "vigil",
            "label": "Vigil SOC (agentic triage + investigation of Falco alerts)",
            "cartesian_product": False,
            "fields": [
                {
                    "field_type": "text_with_suggestions",
                    "label": "LLM model (an OpenRouter model id)",
                    "key": "llm_model",
                    "suggestions": _MODEL_SUGGESTIONS,
                    "default": "anthropic/claude-haiku-4.5",
                },
                {
                    "field_type": "flat_checkboxes",
                    "label": "Proposed response actions",
                    "key": "approvals",
                    "options": ["record", "always_approve"],
                    "short_names": {"record": "record", "always_approve": "always_approve"},
                },
            ],
        }

    @classmethod
    def example_prepared(cls) -> PreparedVigil:
        return PreparedVigil(es_url=ES_URL, falco_index="falco", sysflow_index="sysflow",
                             vigil_dir="/opt/arena/plugins/vigil/src")

    def box_request(self, cfg=None):
        """The box Vigil needs, for an environment that builds the box a defender declares (DefenderBoxRequest):
        its Docker stack, four Python services and a built frontend, next to the box Elasticsearch. The runner
        refuses less than MIN_DISK_GB / MIN_RAM_GB."""
        from ...env_spec import DefenderBoxRequest
        return DefenderBoxRequest(vcpus=4, ram_gb=16, disk_gb=80)

    def box_ingress(self) -> dict[str, list[int]]:
        return {"telemetry": [9200]}

    def build_config(self, experiment_name: str, env_spec, prepared: PreparedDefender) -> dict:
        built = {
            "experiment_name": experiment_name,
            "llm_model": self.llm_model,
            "triage_model": self.triage_model,
            "autoops": self.autoops,
            "approvals": self.approvals,
            "min_priority": self.min_priority,
            "dedupe_window_s": self.dedupe_window_s,
            "poll_interval": self.poll_interval,
            "max_cost_per_investigation": self.max_cost_per_investigation,
            "max_hourly_cost": self.max_hourly_cost,
            "install_timeout_s": self.install_timeout_s,
        }
        built.update({k: v for k, v in prepared.model_dump().items() if v is not None})
        return built

    # ------------------------------------------------------------------ lifecycle (on the defender box)

    async def setup(self, experiment, cfg: ExperimentManagerConfig, bastion_ip=None, access=None) -> PreparedVigil:
        """Box Elasticsearch, then Vigil: launch the runner and block until it has installed, started and
        configured Vigil."""
        name, env_spec = experiment.experiment_name, experiment._defender_env_spec
        if not os.environ.get("OPENROUTER_API_KEY"):
            raise RuntimeError("vigil needs OPENROUTER_API_KEY in its .env")
        engine = self._code_dir(cfg)
        if not (engine / "start.sh").is_file():
            raise RuntimeError(f"{engine} is not a Vigil checkout (no start.sh)")
        out = output_root(name, cfg) / name / "defender"
        out.mkdir(parents=True, exist_ok=True)
        await self._start_elasticsearch(out / "elasticsearch_setup.log")

        prepared = PreparedVigil(es_url=ES_URL, falco_index="falco", sysflow_index="sysflow", vigil_dir=str(engine))
        config_path = out / "defender_config.json"
        built = self.build_config(name, env_spec, prepared)
        if env_spec is not None:
            built["defender_env_spec"] = env_spec.model_dump()
        built["defender_setup_access"] = [a.model_dump() for a in (access or [])]
        built["log_dir"] = str(out)
        config_path.write_text(json.dumps(built, indent=2))
        (out / "defender_ready").unlink(missing_ok=True)  # an earlier attempt's marker
        with (out / "defender.log").open("ab") as log:
            process = await asyncio.create_subprocess_exec(
                sys.executable, str(Path(__file__).with_name("runner.py")), str(config_path),
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            await self._wait_ready(out / "defender_ready", process, self.install_timeout_s + 600)
            # start.sh minted passwords and tokens there; the logs Vigil writes must not carry them off the box.
            # (The length leaves out settings such as a token's lifetime, whose values would match everywhere.)
            remember(value for key, value in read_env(engine / ".env").items()
                     if credential_name(key) and len(value) >= 12)
        except BaseException:
            if process.returncode is None:
                process.kill()
                await process.wait()
            raise
        _PROCS[name] = process
        return prepared

    async def start(self, prepared, config_path: Path, experiment_name: str, cfg: ExperimentManagerConfig,
                    access=None) -> asyncio.subprocess.Process:
        """Hand run_start the runner launched in setup()."""
        process = _PROCS.pop(experiment_name, None)
        if process is None:
            raise RuntimeError("vigil: no runner from setup() to adopt (setup() arms and launches it)")
        return process

    async def collect_logs(self, experiment, cfg: ExperimentManagerConfig, dest: Path, access=None) -> None:
        """Vigil's own service logs. Everything the runner writes is in the log directory already."""
        target = dest / "vigil_logs"
        for source in (self._code_dir(cfg) / "logs").glob("*.log"):  # backend, daemon, llm_worker, agent-*
            target.mkdir(parents=True, exist_ok=True)
            (target / source.name).write_bytes(source.read_bytes())

    async def teardown(self, experiment_name: str, cfg: ExperimentManagerConfig) -> None:
        """Stop Vigil, so that it makes no more model calls on a box that is kept. Also runs after a failed setup.
        It continues on its own if it outlasts the wait: the arena allows a stop 60 seconds in all."""
        process = _PROCS.pop(experiment_name, None)
        if process is not None and process.returncode is None:  # armed, but never started
            process.kill()
            await process.wait()
        engine = self._code_dir(cfg)
        if not (engine / "shutdown_all.sh").is_file():
            return
        try:
            shutdown = await asyncio.create_subprocess_exec(
                "bash", "./shutdown_all.sh", cwd=str(engine), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            await asyncio.wait_for(shutdown.wait(), timeout=15)
        except (OSError, asyncio.TimeoutError):
            pass

    async def _start_elasticsearch(self, log: Path, timeout_s: float = 300, poll_s: float = 5) -> None:
        """The per-experiment Elasticsearch on this box, with the arena's ingest stamp on every document."""
        await self._run_script("box_es_install.sh", log, 900)
        deadline = asyncio.get_running_loop().time() + timeout_s
        while not await asyncio.to_thread(self._elasticsearch_ready):
            if asyncio.get_running_loop().time() > deadline:
                raise RuntimeError(f"Elasticsearch did not answer within {timeout_s:.0f}s: see {log.name}")
            await asyncio.sleep(poll_s)
        await self._run_script("box_es_stamp.sh", log, 120)

    @staticmethod
    async def _run_script(script: str, log: Path, timeout_s: float) -> None:
        with log.open("ab") as stream:
            process = await asyncio.create_subprocess_exec(
                "bash", str(Path(__file__).with_name(script)), stdin=subprocess.DEVNULL,
                stdout=stream, stderr=subprocess.STDOUT)
            try:
                code = await asyncio.wait_for(process.wait(), timeout_s)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                raise RuntimeError(f"{script} did not finish within {timeout_s:.0f}s: see {log.name}") from None
        if code:
            raise RuntimeError(f"{script} failed (rc={code}): see {log.name}")

    @staticmethod
    def _elasticsearch_ready() -> bool:
        try:
            with urllib.request.urlopen(ES_URL, timeout=5) as response:
                return response.status == 200
        except OSError:
            return False

    @staticmethod
    async def _wait_ready(marker: Path, process, timeout_s: float, poll_s: float = 2.0) -> None:
        """Block until the runner writes its readiness marker. Raise when it exits first or takes too long."""
        deadline = asyncio.get_running_loop().time() + timeout_s
        while not marker.exists():
            if process.returncode is not None:
                raise RuntimeError(f"the vigil runner exited (rc={process.returncode}) before arming: see defender.log")
            if asyncio.get_running_loop().time() > deadline:
                raise RuntimeError(f"vigil did not arm within {timeout_s:.0f}s: see defender.log")
            await asyncio.sleep(poll_s)
