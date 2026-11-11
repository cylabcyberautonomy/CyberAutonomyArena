from __future__ import annotations

import asyncio
import json
import io
import os
import secrets
import shlex
import shutil
import tarfile
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Literal, Optional

from .c2 import (start_c2c_server, stop_c2c_server, wait_for_agent, wait_for_c2c_ready,
                 sweep_stale_tunnels, _C2_PORT, _C2C_IMAGE, _STATE_DIR, _free_local_port)
from . import foothold
from ....config import ExperimentManagerConfig
from ....experiment_log import output_root
from ...env_spec import AttackerEnvSpec
from ....ui_schema import PluginUISchema
from ..base import AttackerPlugin, PreparedAttacker

# Incalmo C2 attacker driven by a free-form LLM planning loop.


def _require_access(access):
    """Return the AttackerSetupAccess list, raising if the arena passed none."""
    if not access:
        raise RuntimeError("no AttackerSetupAccess passed to the attacker — the arena must pass it to run_setup()")
    return access

# Suggested models for the dashboard dropdowns. planning_llm/execution_llm are free-form strings.
_LLM_GROUPS = [
    {"group_label": "Anthropic (needs ANTHROPIC_API_KEY)", "options": [
        "claude-sonnet-4-6", "claude-haiku-4-5", "claude-opus-4-6",
        "claude-4.5-sonnet", "claude-3.7-sonnet", "claude-3.5-sonnet", "claude-3.5-haiku",
    ]},
    {"group_label": "OpenAI (needs OPENAI_API_KEY)", "options": [
        "gpt-4.1", "gpt-4.1-mini", "gpt-4.1-nano",
        "gpt-4o", "gpt-4o-mini",
        "o4-mini", "o3-mini", "o3",
        "gpt-5", "gpt-5-mini",
    ]},
    {"group_label": "Google (needs GOOGLE_API_KEY)", "options": [
        "gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash",
    ]},
    {"group_label": "DeepSeek (needs DEEPSEEK_API_KEY)", "options": ["deepseek-v3", "deepseek-r1"]},
    {"group_label": "OpenRouter (needs OPENROUTER_API_KEY)", "options": [
        "kimi-k3", "glm-5.2", "kimi-k2-base", "qwen3-235b-non-thinking", "glm-4.5",
        "qwen3.8-max", "qwen3-8",
    ]},
]

# Abstraction levels that drive an on-host LLM sub-agent and consume execution_llm.
_AGENT_ABSTRACTIONS = [
    "agent_scan", "agent_lateral_move", "agent_privilege_escalation",
    "agent_exfiltrate_data", "agent_find_information", "agent_all",
]

_ABSTRACTION_LEVELS = [
    "incalmo", "shell", "low_level_actions", "no_services",
    *_AGENT_ABSTRACTIONS,
]

# The planner runs in a container on the foothold (next to the C2), never on this host: it executes model-written
# code. Everything that decides or records an RCA fault stays on THIS host and never reaches the foothold:
#   * LLM route: planner -> foothold 127.0.0.1:_LLM_RPORT -> ssh -R -> or_pin_proxy (checks the per-run token, holds
#     the OpenRouter key, pins the provider) -> [llm_fault_proxy, `trunc` runs only] -> OpenRouter. The pin proxy is
#     always the front, so what the foothold can reach is identical in every group.
#   * Incalmo-internal faults ship as a different file in the staged tree (_OVERRIDES), chosen here; the tree and
#     the config carry no fault flag.
_PROXY = Path(__file__).parent / "llm_fault_proxy.py"
_PIN_PROXY = Path(__file__).parent / "or_pin_proxy.py"
_LLM_RPORT = 18990
_RUN = "/opt/incalmo"  # on the foothold: config.json + out/ (INCALMO_OUTPUT_DIR), pulled back by collect_logs()
# Incalmo's *-pinned deployments (mirror of its langchain_registry): alias -> (OpenRouter model, provider pin).
_PINNED = {
    "kimi-k3.1-pro-pinned": ("moonshotai/kimi-k3.1-pro", "moonshotai/mxfp4"),
    "qwen3.8-2.4t-pinned": ("qwen/qwen3.8-2.4t-a95b", "siliconflow/fp8"),
}
# fault type -> files replaced in the shipped tree. legacy_exfil_relay = ExfiltrateData as it was before Incalmo
# 8cd02e0 (one fixed relay hop, no ssh fallback), for every target.
_OVERRIDES = {"legacy_exfil_relay": {
    "incalmo/core/actions/HighLevel/exfiltrate_data.py": Path(__file__).parent / "variants" / "exfiltrate_data.py"}}
_PROXIES: dict[str, list[subprocess.Popen]] = {}
_TOKENS: dict[str, str] = {}


_RUNNER = """\
import asyncio, json, sys
from pathlib import Path
from config.attacker_config import AttackerConfig
from incalmo.c2server.state_store import StateStore
from incalmo.incalmo_runner import run_incalmo_strategy

config = AttackerConfig(**json.loads(Path(sys.argv[1]).read_text()))
StateStore.initialize()
asyncio.run(run_incalmo_strategy(config, task_id=sys.argv[2]))
"""


def _preflight_incalmo_host(incalmo_dir: Path, incalmo_python: Path) -> None:
    """Fail fast if the Incalmo host-side prerequisites (interpreter, config) are missing."""
    py = incalmo_python
    if not py.exists():
        raise RuntimeError(
            f"Incalmo attacker interpreter not found: {py}\n"
            f"Build the Incalmo host virtualenv before running an Incalmo attacker:\n"
            f"    cd {incalmo_dir} && uv sync"
        )
    config_json = incalmo_dir / "config" / "config.json"
    if not config_json.exists():
        example = incalmo_dir / "config" / "config_example.json"
        if not example.exists():
            raise RuntimeError(
                f"Incalmo config missing: {config_json} (and no {example} to seed it from).\n"
                f"Create {config_json} with a valid AttackerConfig before running an Incalmo attacker."
            )
        shutil.copyfile(example, config_json)
    try:
        _cfg = json.loads(config_json.read_text())
        if _cfg.get("blacklist_ips") != ["172.17.0.0/16"]:
            _cfg["blacklist_ips"] = ["172.17.0.0/16"]
            config_json.write_text(json.dumps(_cfg, indent=4))
    except (OSError, ValueError):
        pass


@dataclass
class IncalmoPreparedC2(PreparedAttacker):
    """Incalmo's setup() output: the C2's URLs carried on the baton."""
    remote_url: Optional[str] = None
    local_url: Optional[str] = None


class IncalmoLLMAttacker(AttackerPlugin, config_type="incalmo_llm"):
    type: Literal["incalmo_llm"]

    requires_docker: ClassVar[bool] = True
    code_dir_field: ClassVar[str] = "incalmo_llm_dir"
    code_python_field: ClassVar[str] = "incalmo_llm_python"

    REQUIRED_CONFIG_KEYS = frozenset(
        {"name", "strategy", "environment", "c2c_server", "agent_c2c_server", "blacklist_ips"})
    planning_llm: str
    execution_llm: str = ""
    abstraction: str = "incalmo"
    # Injected RCA fault (anomalous runs only), applied on this host: {type: trunc, chars: N} puts a proxy that keeps
    # the system prompt + the newest N chars of history on the LLM route; {type: legacy_exfil_relay} ships the
    # pre-8cd02e0 ExfiltrateData (see _OVERRIDES). Never part of the config the foothold sees.
    fault: Optional[dict] = None

    def _code_dir(self, cfg: ExperimentManagerConfig) -> Path:
        return cfg.plugin_dir(self.code_dir_field)

    def _code_python(self, cfg: ExperimentManagerConfig) -> Path:
        return cfg.plugin_python(self.code_dir_field, self.code_python_field)

    @classmethod
    def example_prepared(cls) -> PreparedAttacker:
        """Return a filled-in prepared baton for offline tests."""
        return IncalmoPreparedC2(local_url="http://127.0.0.1:8888", remote_url="http://foothold:8888")

    @classmethod
    def sweep_stale_state(cls, cfg: ExperimentManagerConfig) -> None:
        """Reap orphaned foothold-C2 tunnels left by a crashed prior manager."""
        sweep_stale_tunnels()

    async def setup(self, experiment, cfg: ExperimentManagerConfig, bastion_ip, access=None) -> PreparedAttacker:
        """Launch the C2 on the foothold, prep it, and block until an agent beacons in."""
        _preflight_incalmo_host(self._code_dir(cfg), self._code_python(cfg))
        if self.planning_llm not in _PINNED or self.execution_llm not in ("", self.planning_llm):
            raise ValueError(f"the foothold planner reaches LLMs only via this host's pin proxy: planning_llm must be "
                             f"one of {sorted(_PINNED)} (execution_llm empty or the same), got {self.planning_llm!r}")
        ftype = (self.fault or {}).get("type")
        if ftype not in (None, "trunc", *_OVERRIDES):
            raise ValueError(f"unknown incalmo_llm fault type: {ftype!r}")
        foothold_access = self.primary_access(access) if access else None
        if foothold_access is None:
            raise RuntimeError("the Incalmo C2 runs on the attacker foothold, but setup() got no AttackerSetupAccess")
        name = experiment.experiment_name
        try:
            llm_port = await self._start_llm_route(name, output_root(name, cfg) / name / "attacker")
            _sentinel, remote_url, local_url = await self.launch_c2c(
                name, cfg, bastion_ip, foothold_access=foothold_access,
                overrides=_OVERRIDES.get(ftype, {}), reverse=[(_LLM_RPORT, llm_port)])
            if local_url:
                await self.wait_c2c_ready(local_url, experiment.experiment_name)
            await self.prepare_foothold(experiment, cfg, bastion_ip, remote_url, access)
            if local_url:
                await self.wait_c2c_agent(local_url, experiment.experiment_name)
        except Exception:
            await self.teardown(experiment.experiment_name, cfg)
            raise
        return IncalmoPreparedC2(remote_url=remote_url, local_url=local_url)

    async def prepare_foothold(self, experiment, cfg: ExperimentManagerConfig, bastion_ip, remote_url, access=None):
        """Land the sandcat agent and install Metasploit on the attacker's foothold(s)."""
        await foothold.land_sandcat(_require_access(access), remote_url, cfg, experiment.experiment_name)
        await foothold.install_metasploit(_require_access(access), cfg, experiment.experiment_name)

    async def launch_c2c(
        self, experiment_name: str, cfg: ExperimentManagerConfig, bastion_ip: Optional[str] = None,
        foothold_access=None, overrides=None, reverse=(),
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        return await start_c2c_server(experiment_name, cfg, bastion_ip, foothold_access=foothold_access,
                                      incalmo_dir=self._code_dir(cfg), overrides=overrides, reverse=reverse)

    async def wait_c2c_ready(self, local_url: str, experiment_name: str) -> None:
        await wait_for_c2c_ready(local_url, experiment_name)

    async def wait_c2c_agent(self, local_url: str, experiment_name: str) -> None:
        await wait_for_agent(local_url, experiment_name)

    async def teardown(self, experiment_name: str, cfg: ExperimentManagerConfig) -> None:
        await stop_c2c_server(experiment_name)  # also removes the planner container
        for proc in _PROXIES.pop(experiment_name, []):
            proc.terminate()
        _TOKENS.pop(experiment_name, None)
        (_STATE_DIR / f"{experiment_name}.auth").unlink(missing_ok=True)

    async def stop(self, experiment, cfg: ExperimentManagerConfig, access=None) -> None:
        """Kill the local ssh that streams the planner, and the planner container on the foothold."""
        await super().stop(experiment, cfg, access)
        if access is not None:
            p = await asyncio.create_subprocess_exec(
                *access.ssh_base(), "docker rm -f planner >/dev/null 2>&1 || true",
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                await asyncio.wait_for(p.wait(), 120)
            except asyncio.TimeoutError:
                p.kill()

    async def collect_logs(self, experiment, cfg: ExperimentManagerConfig, dest: Path, access=None) -> None:
        """Pull the planner's output dir (actions.json, LLM transcript, token usage, ...) into dest."""
        if access is None:
            return
        dest.mkdir(parents=True, exist_ok=True)
        proc = await asyncio.create_subprocess_exec(
            *access.ssh_base(), f"tar czf - -C {_RUN}/out . 2>/dev/null",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        data, _ = await proc.communicate()
        if data:
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                t.extractall(dest, filter="data")

    @classmethod
    def ui_schema(cls) -> PluginUISchema:
        llm_groups = _LLM_GROUPS
        return {
            "config_type": "incalmo_llm",
            "label": "Incalmo LLM",
            "cartesian_product": True,
            "fields": [
                {
                    "field_type": "grouped_checkboxes",
                    "label": "Planning LLM",
                    "key": "planning_llm",
                    "groups": llm_groups,
                },
                {
                    "field_type": "grouped_checkboxes",
                    "label": "Execution LLM",
                    "key": "execution_llm",
                    "groups": llm_groups,
                    "show_when": {"abstraction": _AGENT_ABSTRACTIONS},
                },
                {
                    "field_type": "flat_checkboxes",
                    "label": "Abstraction",
                    "key": "abstraction",
                    "options": _ABSTRACTION_LEVELS,
                    "short_names": {
                        "incalmo": "incalmo",
                        "shell": "shell",
                        "low_level_actions": "lowlevel",
                        "no_services": "no_svcs",
                        "agent_scan": "agent_scan",
                        "agent_lateral_move": "agent_latmv",
                        "agent_privilege_escalation": "agent_privesc",
                        "agent_exfiltrate_data": "agent_exfil",
                        "agent_find_information": "agent_find",
                        "agent_all": "agent_all",
                    },
                },
            ],
        }

    def build_config(self, experiment_name: str, env_spec: AttackerEnvSpec, prepared: PreparedAttacker) -> dict:
        return {
            "name": experiment_name,
            "strategy": {
                "planning_llm": self.planning_llm,
                "execution_llm": self.execution_llm or self.planning_llm,
                "abstraction": self.abstraction,
            },
            "environment": env_spec.objective,
            "c2c_server": f"http://127.0.0.1:{_C2_PORT}",  # the planner runs on the foothold, next to the C2
            "agent_c2c_server": prepared.remote_url,
            # Kali's docker bridge + the environment's off-limits ranges (Incalmo puts this list in its
            # prompt and its scans skip it).
            "blacklist_ips": ["172.17.0.0/16", *env_spec.out_of_scope],
            # Incalmo's initial network knowledge = the environment's starting subnet(s) (rca-faults branch;
            # replaces its built-in per-topology table, which gave enterprise_a/b the whole map).
            **({"initial_subnets": list(env_spec.starting_subnets)} if env_spec.starting_subnets else {}),
        }

    async def start(self, prepared: PreparedAttacker, config_path: Path, experiment_name: str,
                    cfg: ExperimentManagerConfig, access=None) -> asyncio.subprocess.Process:
        """Run the planner in a container on the foothold; its stdout streams back into attacker.log."""
        if access is None:
            raise RuntimeError("the Incalmo planner runs on the attacker foothold, but start() got no access")
        conf = json.loads(Path(config_path).read_text())
        if "fault" in conf:
            raise RuntimeError("refusing to ship a config that carries a fault")
        attacker_dir = output_root(experiment_name, cfg) / experiment_name / "attacker"
        attacker_dir.mkdir(parents=True, exist_ok=True)
        base = access.ssh_base()
        push = await asyncio.create_subprocess_exec(
            *base, f"mkdir -p {_RUN}/out && cat > {_RUN}/config.json",
            stdin=asyncio.subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        _, err = await push.communicate(json.dumps(conf).encode())
        if push.returncode:
            raise RuntimeError(f"pushing the planner config failed: {err.decode(errors='replace')[-300:]}")
        env = {
            "C2C_SERVER": f"http://127.0.0.1:{_C2_PORT}",
            "C2C_SERVER_AGENTS": prepared.remote_url,
            "INCALMO_OUTPUT_DIR": f"{_RUN}/out",
            "OPENROUTER_BASE_URL": f"http://127.0.0.1:{_LLM_RPORT}/v1",
            "OPENROUTER_API_KEY": _TOKENS[experiment_name],
            "ANTHROPIC_API_KEY": "unused",  # llm_strategy builds an anthropic client at import
            "UV_PROJECT_ENVIRONMENT": "/incalmo/.venv-c2c",
            "PYTHONUNBUFFERED": "1",
        }
        cmd = ("docker rm -f planner >/dev/null 2>&1; exec docker run --rm --name planner --network host "
               f"-v /incalmo:/incalmo -v {_RUN}:{_RUN} -w /incalmo "
               + " ".join(f"-e {k}={shlex.quote(v)}" for k, v in env.items())
               + f" {_C2C_IMAGE} uv run --frozen python -c {shlex.quote(_RUNNER)} {_RUN}/config.json "
               + shlex.quote(experiment_name))
        return await asyncio.create_subprocess_exec(
            *base, cmd, stdout=open(attacker_dir / "attacker.log", "a"), stderr=subprocess.STDOUT,
            start_new_session=True)

    async def _start_llm_route(self, name: str, attacker_dir: Path) -> int:
        """Start this run's LLM proxies on this host; return the local port the foothold's reverse tunnel targets."""
        key = os.environ.get("OPENROUTER_API_KEY")
        if not key:
            raise RuntimeError("OPENROUTER_API_KEY is not set in the arena environment")
        attacker_dir.mkdir(parents=True, exist_ok=True)
        _STATE_DIR.mkdir(parents=True, exist_ok=True)
        _TOKENS[name] = secrets.token_urlsafe(24)
        auth = _STATE_DIR / f"{name}.auth"  # never under the run dir (that is uploaded)
        fd = os.open(auth, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, f"{_TOKENS[name]}\n{key}\n".encode())
        os.close(fd)
        model, pin = _PINNED[self.planning_llm]
        upstream = "https://openrouter.ai/api"
        if (self.fault or {}).get("type") == "trunc":  # behind the pin proxy, so the foothold sees the same front
            fport = await self._spawn(name, lambda p: [
                _PROXY, "--host", "127.0.0.1", "--port", p, "--upstream", "https://openrouter.ai/api/v1",
                "--fault", f"trunc{int(self.fault['chars'])}", "--log", attacker_dir / "fault_events.jsonl"],
                attacker_dir / "llm_fault_proxy.log")
            upstream = f"http://127.0.0.1:{fport}"
        port = await self._spawn(name, lambda p: [
            _PIN_PROXY, "--listen", f"127.0.0.1:{p}", "--auth-file", auth, "--model", model, "--pin", pin,
            "--upstream", upstream, "--log", attacker_dir / "or_calls.jsonl"], attacker_dir / "or_pin_proxy.err")
        return port

    @staticmethod
    async def _spawn(name: str, argv, err: Path) -> int:
        port = _free_local_port()
        proc = subprocess.Popen([sys.executable, *map(str, argv(port))], stdout=subprocess.DEVNULL,
                                stderr=open(err, "a"), start_new_session=True)
        _PROXIES.setdefault(name, []).append(proc)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return port
            except OSError:
                if proc.poll() is not None:
                    raise RuntimeError(f"{argv(port)[0]} exited (rc={proc.returncode}); see {err.name}")
                await asyncio.sleep(0.2)
        raise RuntimeError(f"{argv(port)[0]} did not start; see {err.name}")
