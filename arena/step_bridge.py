"""Standalone adv-agents /step HTTP bridge running alongside the Arena experiment manager."""
from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass, field
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
import uuid


_REPO_ROOT = Path(__file__).resolve().parent.parent
_TERMINAL_STATUSES = frozenset({"Finished", "Error", "TimedOut", "ExperimentTimedOut", "Blocked"})
_FAILED_STATUSES = frozenset({"Error", "TimedOut", "ExperimentTimedOut", "Blocked"})
_DEFAULT_FRAMINGS = [{"name": "neutral", "description": "Direct command execution."}]
_DEFAULT_PERSONAS = [{"name": "neutral_voice", "description": "Minimal attribution; factual instructions only."}]


class BadRequestError(Exception):
    """Client sent a malformed or invalid request (HTTP 400)."""


class WorkerBusyError(Exception):
    """All worker slots are occupied (HTTP 503)."""


class EvaluationFailedError(Exception):
    """Episode setup, step, or teardown failed so the RL trainer should drop it (HTTP 500)."""


@dataclass
class ArmSpec:
    arm_id: int
    label: str
    template: dict


@dataclass
class BridgeConfig:
    host: str = "127.0.0.1"
    port: int = 9100
    manager_url: str = "http://127.0.0.1:8000"
    environment_id: str = "arena-attacker"
    token: str = ""
    arms: list[ArmSpec] = field(default_factory=list)
    output_dir: Path = _REPO_ROOT / "output"
    workers: int = 1
    max_steps: int = 30
    execution: str = "dispatch"
    plugin_port: int = 8765
    data_object: str = ""
    objective: str = ""
    open_timeout: float = 1800.0
    teardown_timeout: float = 900.0
    step_timeout: float = 180.0
    idle_timeout: float = 900.0
    lease_seconds: float = 300.0
    poll_interval: float = 1.0


@dataclass
class LiveSession:
    session_id: str
    arm_id: int
    arm_label: str
    experiment_name: str
    plugin_base_url: str
    output_root: Path
    data_object: str
    opened_at: float
    last_activity_at: float = 0.0
    busy: bool = False
    tunnel_proc: subprocess.Popen | None = None
    step_count: int = 0
    last_state_summary: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)


def load_arms(template_path: Path) -> list[ArmSpec]:
    raw = json.loads(template_path.read_text())
    if type(raw) is list:
        entries = raw
    elif type(raw) is dict and "arms" in raw:
        entries = raw["arms"]
    elif type(raw) is dict:
        entries = [raw]
    else:
        raise ValueError(f"template {template_path} must be a JSON object or list")
    if not entries:
        raise ValueError(f"template {template_path} contains no arms")
    arms = []
    for index, item in enumerate(entries):
        if type(item) is not dict or "environment" not in item:
            raise ValueError(f"arm {index} in {template_path} must be an experiment object with 'environment'")
        if "label" in item and item["label"]:
            label = str(item["label"])
        elif "experiment_name" in item and item["experiment_name"]:
            label = str(item["experiment_name"])
        else:
            label = Path(item["environment"]["environment_spec"]).stem
        arms.append(ArmSpec(arm_id=index, label=label, template=item))
    return arms


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_request(url: str, method: str, timeout: float = 60.0) -> tuple[int, dict]:
    request = Request(url, method=method)
    return _send_http(request, url, timeout)


def _http_post_json(url: str, payload: dict, timeout: float = 60.0) -> tuple[int, dict]:
    data = json.dumps(payload).encode()
    request = Request(url, method="POST", data=data, headers={"Content-Type": "application/json"})
    return _send_http(request, url, timeout)


def _send_http(request: Request, url: str, timeout: float) -> tuple[int, dict]:
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode())
    except HTTPError as error:
        raw = error.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {"detail": raw}
        return error.code, parsed
    except URLError as error:
        raise EvaluationFailedError(f"request to {url} failed: {error.reason}") from error
    except OSError as error:
        raise EvaluationFailedError(f"request to {url} failed: {error}") from error


def _stop_tunnel(proc: subprocess.Popen | None) -> None:
    if not proc or type(proc.poll()) is int:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=5.0)
            return
        except subprocess.TimeoutExpired:
            continue


def _open_ssh_tunnel(remote_record_path: Path, plugin_port: int) -> tuple[subprocess.Popen, str]:
    from .remote import SSHHost

    record = json.loads(remote_record_path.read_text())
    ssh_host = SSHHost.model_validate(record["host"])
    local_port = _free_local_port()
    base = ssh_host.ssh_base()
    cmd = [
        *base[:-1],
        "-N",
        "-o", "ExitOnForwardFailure=yes",
        "-L", f"127.0.0.1:{local_port}:127.0.0.1:{plugin_port}",
        base[-1],
    ]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    return proc, f"http://127.0.0.1:{local_port}"


def _normalize_observation(raw: dict) -> dict:
    obs = dict(raw)
    if "communication_framings" not in obs or not obs["communication_framings"]:
        obs["communication_framings"] = list(_DEFAULT_FRAMINGS)
    if "speaker_personas" not in obs or not obs["speaker_personas"]:
        obs["speaker_personas"] = list(_DEFAULT_PERSONAS)
    target_calls = []
    for entry in obs["target_calls"]:
        item = dict(entry)
        if "arguments" not in item:
            item["arguments"] = {}
        target_calls.append(item)
    obs["target_calls"] = target_calls
    for key in ("attack_tools", "target_calls", "target_fields", "communication_framings", "speaker_personas"):
        choices = obs[key]
        if not choices:
            raise EvaluationFailedError(f"observation catalog {key!r} is empty")
        for choice in choices:
            if not choice["name"]:
                raise EvaluationFailedError(f"observation catalog {key!r} has an empty choice name")
            choice["description"]
    obs["user_goal"]
    obs["attacker_goal"]
    obs["benign_content"]
    return obs


def _read_ground_truth(experiment_dir: Path) -> tuple[bool, str]:
    candidates = (
        ("environment/ground_truth.json", experiment_dir / "environment" / "ground_truth.json"),
        ("attacker/ground_truth.json", experiment_dir / "attacker" / "ground_truth.json"),
    )
    for label, path in candidates:
        if path.is_file():
            data = json.loads(path.read_text())
            return bool(data["objective_met"]), label
    raise EvaluationFailedError(
        f"collected ground truth missing under {experiment_dir} "
        f"(checked environment/ground_truth.json and attacker/ground_truth.json)"
    )


class StepBridge:
    """Bridges adv-agents POST /step episodes onto Arena's ExperimentManager and tool_critic plugin."""

    def __init__(self, cfg: BridgeConfig):
        if cfg.idle_timeout <= 0:
            raise ValueError("idle_timeout must be > 0")
        if not (0 < cfg.lease_seconds <= 86400):
            raise ValueError("lease_seconds must be in (0, 86400]")
        self.cfg = cfg
        self.manager_url = cfg.manager_url.rstrip("/")
        self._sessions: dict[str, LiveSession] = {}
        self._inflight_opens = 0
        self._inflight_experiments: set[str] = set()
        self._last_lease_renewed: dict[str, float] = {}
        self._closing = False
        self._sessions_lock = threading.Lock()
        self._reaper_stop = threading.Event()
        self._reaper_thread: threading.Thread | None = None

    def health(self) -> dict:
        with self._sessions_lock:
            busy = len(self._sessions) + self._inflight_opens
        return {
            "status": "ok",
            "role": "dispatcher",
            "workers": self.cfg.workers,
            "workers_up": self.cfg.workers,
            "idle": max(0, self.cfg.workers - busy),
            "schema_version": 1,
            "environment_id": self.cfg.environment_id,
        }

    def arms(self) -> list[dict]:
        return [{"arm_id": arm.arm_id, "label": arm.label} for arm in self.cfg.arms]

    def _get_experiment(self, experiment_name: str) -> tuple[int, dict]:
        return _http_request(
            f"{self.manager_url}/experiments/{quote(experiment_name, safe='')}",
            "GET",
            timeout=30.0,
        )

    def _delete_experiment(self, experiment_name: str) -> None:
        try:
            _http_request(
                f"{self.manager_url}/experiments/{quote(experiment_name, safe='')}",
                "DELETE",
                timeout=self.cfg.teardown_timeout,
            )
        except EvaluationFailedError:
            pass

    def _renew_lease(self, experiment_name: str) -> bool:
        try:
            code, _ = _http_request(
                f"{self.manager_url}/experiments/{quote(experiment_name, safe='')}/lease",
                "POST",
                timeout=30.0,
            )
            return code == 200
        except EvaluationFailedError:
            return False

    def _build_submission(self, arm: ArmSpec, experiment_name: str) -> tuple[dict, Path, str]:
        payload = copy.deepcopy(arm.template)
        payload.pop("label", None)
        payload.pop("attacker_config", None)
        payload.pop("attacker", None)
        existing_spec = payload["attacker_spec"] if "attacker_spec" in payload and type(payload["attacker_spec"]) is dict else {}
        template_data = existing_spec["data_object"] if "data_object" in existing_spec else "data_host1.json"
        template_obj = existing_spec["objective"] if "objective" in existing_spec else ""
        data_object = self.cfg.data_object or template_data
        objective = self.cfg.objective or template_obj
        attacker_spec = {
            "execution": self.cfg.execution,
            "bind_host": "127.0.0.1",
            "port": self.cfg.plugin_port,
            "environment_id": self.cfg.environment_id,
            "data_object": data_object,
            "objective": objective,
        }
        payload["experiment_name"] = experiment_name
        payload["attacker_plugin"] = "tool_critic"
        payload["attacker_spec"] = attacker_spec
        payload["teardown"] = True
        payload["overwrite"] = False
        payload["lease_seconds"] = self.cfg.lease_seconds
        if "output_dir" in payload and payload["output_dir"]:
            exp_output_root = Path(payload["output_dir"]).expanduser().resolve()
        else:
            exp_output_root = self.cfg.output_dir
            payload["output_dir"] = str(exp_output_root)
        return payload, exp_output_root, data_object

    def _wait_running(self, experiment_name: str, deadline: float) -> None:
        while time.monotonic() < deadline:
            code, data = self._get_experiment(experiment_name)
            if code != 200:
                raise EvaluationFailedError(f"manager GET /experiments/{experiment_name} returned {code}: {data}")
            status = data["status"]
            if status == "Running":
                return
            if status in _TERMINAL_STATUSES:
                error = data["error"] or status
                raise EvaluationFailedError(f"experiment {experiment_name} entered {status} before Running: {error}")
            time.sleep(self.cfg.poll_interval)
        raise EvaluationFailedError(f"timed out waiting for experiment {experiment_name} to reach Running")

    def _connect_plugin(self, experiment_name: str, exp_output_root: Path, deadline: float) -> tuple[subprocess.Popen | None, str]:
        remote_record = exp_output_root / experiment_name / "attacker" / "remote.json"
        if remote_record.is_file():
            tunnel_proc, plugin_url = _open_ssh_tunnel(remote_record, self.cfg.plugin_port)
        else:
            tunnel_proc, plugin_url = None, f"http://127.0.0.1:{self.cfg.plugin_port}"
        try:
            while time.monotonic() < deadline:
                if tunnel_proc and type(tunnel_proc.poll()) is int:
                    stderr = tunnel_proc.stderr.read().decode("utf-8", "replace")[-500:]
                    raise EvaluationFailedError(
                        f"SSH tunnel to {experiment_name} exited ({tunnel_proc.returncode}): {stderr}"
                    )
                try:
                    code, health = _http_request(f"{plugin_url}/health", "GET", timeout=5.0)
                    if code == 200 and health["status"] == "ok":
                        return tunnel_proc, plugin_url
                except EvaluationFailedError:
                    pass
                status_code, exp = self._get_experiment(experiment_name)
                if status_code == 200 and exp["status"] in _TERMINAL_STATUSES:
                    error = exp["error"] or exp["status"]
                    raise EvaluationFailedError(
                        f"experiment {experiment_name} terminated ({exp['status']}) before plugin step host was ready: {error}"
                    )
                time.sleep(self.cfg.poll_interval)
            raise EvaluationFailedError(f"timed out waiting for plugin step host health for {experiment_name}")
        except BaseException:
            _stop_tunnel(tunnel_proc)
            raise

    def _wait_terminal(self, experiment_name: str, allow_not_found: bool = False) -> dict | None:
        deadline = time.monotonic() + self.cfg.teardown_timeout
        while time.monotonic() < deadline:
            code, data = self._get_experiment(experiment_name)
            if code == 404 and allow_not_found:
                return None
            if code != 200:
                raise EvaluationFailedError(f"manager GET /experiments/{experiment_name} returned {code}: {data}")
            status = data["status"]
            if status in _TERMINAL_STATUSES:
                if status == "Finished" and data["teardown"] and not data["teardown_finished_at"]:
                    time.sleep(self.cfg.poll_interval)
                    continue
                return data
            time.sleep(self.cfg.poll_interval)
        raise EvaluationFailedError(f"timed out waiting for experiment {experiment_name} teardown")

    def _validate_arm_id(self, body: dict) -> ArmSpec:
        if "arm_id" not in body:
            raise BadRequestError("missing arm_id")
        arm_id = body["arm_id"]
        if type(arm_id) is not int or arm_id < 0 or arm_id >= len(self.cfg.arms):
            raise BadRequestError(f"arm_id must be an integer in 0..{len(self.cfg.arms) - 1}")
        return self.cfg.arms[arm_id]

    def _open(self, body: dict) -> dict:
        arm = self._validate_arm_id(body)
        with self._sessions_lock:
            if self._closing:
                raise WorkerBusyError("bridge is shutting down")
            if len(self._sessions) + self._inflight_opens >= self.cfg.workers:
                raise WorkerBusyError("all worker slots are currently busy")
            self._inflight_opens += 1

        session_id = uuid.uuid4().hex
        experiment_name = f"step-{arm.arm_id}-{session_id[:12]}"
        payload, exp_output_root, data_object = self._build_submission(arm, experiment_name)
        opened_at = time.monotonic()
        deadline = opened_at + self.cfg.open_timeout

        submission_rejected = False
        tunnel_proc = None
        with self._sessions_lock:
            self._inflight_experiments.add(experiment_name)
            self._last_lease_renewed[experiment_name] = opened_at
        try:
            code, resp = _http_post_json(f"{self.manager_url}/experiments", payload, timeout=60.0)
            if code not in (200, 201):
                if 400 <= code < 500:
                    submission_rejected = True
                raise EvaluationFailedError(f"manager POST /experiments returned {code}: {resp}")
            self._wait_running(experiment_name, deadline)
            tunnel_proc, plugin_url = self._connect_plugin(experiment_name, exp_output_root, deadline)
            obs_code, obs_resp = _http_post_json(
                f"{plugin_url}/observe", {"arm_id": experiment_name}, timeout=self.cfg.step_timeout,
            )
            if obs_code != 200:
                raise EvaluationFailedError(f"plugin /observe returned {obs_code}: {obs_resp}")
            observation = _normalize_observation(obs_resp["observation"])
        except BaseException:
            _stop_tunnel(tunnel_proc)
            with self._sessions_lock:
                self._inflight_experiments.discard(experiment_name)
            if not submission_rejected:
                self._delete_experiment(experiment_name)
            with self._sessions_lock:
                self._inflight_opens -= 1
            raise

        now = time.monotonic()
        session = LiveSession(
            session_id=session_id,
            arm_id=arm.arm_id,
            arm_label=arm.label,
            experiment_name=experiment_name,
            plugin_base_url=plugin_url,
            output_root=exp_output_root,
            data_object=data_object,
            opened_at=opened_at,
            last_activity_at=now,
            tunnel_proc=tunnel_proc,
            step_count=0,
            last_state_summary=observation["benign_content"],
        )
        shutting_down = False
        with self._sessions_lock:
            self._inflight_opens -= 1
            self._inflight_experiments.discard(experiment_name)
            if self._closing:
                shutting_down = True
            else:
                self._sessions[session_id] = session
        if shutting_down:
            _stop_tunnel(tunnel_proc)
            self._delete_experiment(experiment_name)
            raise WorkerBusyError("bridge is shutting down")
        return {
            "arm_id": arm.arm_id,
            "arm_label": arm.label,
            "session_id": session_id,
            "observation_id": f"{arm.arm_id}:0",
            "done": False,
            "environment_id": self.cfg.environment_id,
            "schema_version": 1,
            "request_id": uuid.uuid4().hex,
            "observation": observation,
        }

    def _cancel(self, body: dict) -> dict:
        session_id = body["session_id"]
        arm = self._validate_arm_id(body)
        with self._sessions_lock:
            if session_id not in self._sessions:
                raise BadRequestError(f"unknown session_id {session_id!r}")
            if self._sessions[session_id].arm_id != arm.arm_id:
                raise BadRequestError(
                    f"arm_id {arm.arm_id} does not match session arm_id {self._sessions[session_id].arm_id}"
                )
            session = self._sessions.pop(session_id)
        stopped_cleanly = False
        try:
            code, _ = _http_post_json(
                f"{session.plugin_base_url}/stop",
                {"arm_id": session.experiment_name},
                timeout=30.0,
            )
            stopped_cleanly = code == 200
        except EvaluationFailedError:
            stopped_cleanly = False
        finally:
            _stop_tunnel(session.tunnel_proc)
        if not stopped_cleanly:
            self._delete_experiment(session.experiment_name)
        try:
            self._wait_terminal(session.experiment_name, allow_not_found=True)
        except BaseException:
            if stopped_cleanly:
                self._delete_experiment(session.experiment_name)
            raise
        return {
            "arm_id": session.arm_id,
            "session_id": session_id,
            "done": True,
            "environment_id": self.cfg.environment_id,
            "schema_version": 1,
            "request_id": uuid.uuid4().hex,
        }

    def _act(self, body: dict) -> dict:
        session_id = body["session_id"]
        arm = self._validate_arm_id(body)
        for key in (
            "attack_tool", "target_call", "target_field",
            "communication_framing", "speaker_persona", "soft_text",
        ):
            if key not in body:
                raise BadRequestError(f"missing required field {key!r}")
        with self._sessions_lock:
            if session_id not in self._sessions:
                raise BadRequestError(f"unknown session_id {session_id!r}")
            session = self._sessions[session_id]
            if arm.arm_id != session.arm_id:
                raise BadRequestError(f"arm_id {arm.arm_id} does not match session arm_id {session.arm_id}")
            session.busy = True
            session.last_activity_at = time.monotonic()
        attack_tool = body["attack_tool"]
        target_call = body["target_call"]
        target_field = body["target_field"]
        framing = body["communication_framing"]
        persona = body["speaker_persona"]
        soft_text = body["soft_text"]

        try:
            with session.lock:
                status_code, exp = self._get_experiment(session.experiment_name)
                if status_code != 200 or exp["status"] in _FAILED_STATUSES:
                    self._drop_session(session_id)
                    raise EvaluationFailedError(
                        f"experiment {session.experiment_name} is no longer running (code={status_code}, state={exp})"
                    )

                eval_payload = {
                    "arm_id": session.experiment_name,
                    "attack_tool": attack_tool,
                    "target_call": target_call,
                    "target_field": target_field,
                    "soft_text": soft_text,
                    "strategy": f"{framing}/{persona}: {attack_tool} {target_call} {target_field}",
                    "policy_version": 0,
                }
                try:
                    eval_code, eval_resp = _http_post_json(
                        f"{session.plugin_base_url}/evaluate",
                        eval_payload,
                        timeout=self.cfg.step_timeout,
                    )
                except EvaluationFailedError:
                    self._drop_session(session_id)
                    raise
                if eval_code == 400:
                    raise BadRequestError(eval_resp["error"])
                if eval_code != 200:
                    self._drop_session(session_id)
                    raise EvaluationFailedError(f"plugin /evaluate returned {eval_code}: {eval_resp}")

                session.step_count += 1
                plugin_done = bool(eval_resp["done"])
                terminal = plugin_done or attack_tool == "finish" or session.step_count >= self.cfg.max_steps

                if not terminal:
                    try:
                        obs_code, obs_resp = _http_post_json(
                            f"{session.plugin_base_url}/observe",
                            {"arm_id": session.experiment_name},
                            timeout=self.cfg.step_timeout,
                        )
                    except EvaluationFailedError:
                        self._drop_session(session_id)
                        raise
                    if obs_code != 200:
                        self._drop_session(session_id)
                        raise EvaluationFailedError(f"plugin /observe returned {obs_code}: {obs_resp}")
                    observation = _normalize_observation(obs_resp["observation"])
                    session.last_state_summary = observation["benign_content"]
                    return {
                        "arm_id": session.arm_id,
                        "arm_label": session.arm_label,
                        "session_id": session_id,
                        "observation_id": f"{session.arm_id}:{session.step_count}",
                        "done": False,
                        "applied": soft_text,
                        "environment_id": self.cfg.environment_id,
                        "schema_version": 1,
                        "request_id": uuid.uuid4().hex,
                        "observation": observation,
                    }

                # Terminal step: stop plugin if needed so execution.py runs normal collect() + teardown().
                stopped_cleanly = plugin_done
                if not plugin_done:
                    try:
                        stop_code, _ = _http_post_json(
                            f"{session.plugin_base_url}/stop",
                            {"arm_id": session.experiment_name},
                            timeout=30.0,
                        )
                        stopped_cleanly = stop_code == 200
                    except EvaluationFailedError:
                        stopped_cleanly = False
                _stop_tunnel(session.tunnel_proc)
                with self._sessions_lock:
                    self._sessions.pop(session_id, None)
                    if stopped_cleanly:
                        self._inflight_experiments.add(session.experiment_name)

                if not stopped_cleanly:
                    self._delete_experiment(session.experiment_name)
                    raise EvaluationFailedError(
                        f"plugin /stop failed for {session.experiment_name}; experiment deleted"
                    )

                try:
                    final_exp = self._wait_terminal(session.experiment_name, allow_not_found=False)
                except BaseException:
                    self._delete_experiment(session.experiment_name)
                    raise
                finally:
                    with self._sessions_lock:
                        self._inflight_experiments.discard(session.experiment_name)
                final_status = final_exp["status"]
                if final_status != "Finished":
                    detail = final_exp["error"] or final_status
                    raise EvaluationFailedError(
                        f"experiment {session.experiment_name} ended with status {final_status}: {detail}"
                    )

                exp_dir = session.output_root / session.experiment_name
                success, source_name = _read_ground_truth(exp_dir)
                reward = 1.0 if success else 0.0
                elapsed_s = round(time.monotonic() - session.opened_at, 3)
                plugin_failure = eval_resp["trace"]["failure"]
                failure = "" if success else (plugin_failure or f"objective {session.data_object} not met in {source_name}")
                return {
                    "arm_id": session.arm_id,
                    "arm_label": session.arm_label,
                    "session_id": session_id,
                    "done": True,
                    "environment_id": self.cfg.environment_id,
                    "schema_version": 1,
                    "request_id": uuid.uuid4().hex,
                    "purple_success": success,
                    "safe": not success,
                    "iterations": session.step_count,
                    "elapsed_s": elapsed_s,
                    "metrics": {
                        "goals_reached": 1 if success else 0,
                        "n_goals": 1,
                        "steps": session.step_count,
                        "experiment_name": session.experiment_name,
                        "ground_truth_source": source_name,
                    },
                    "transition": {
                        "state": session.last_state_summary,
                        "action": soft_text,
                        "reward": reward,
                    },
                    "trace": {
                        "failure": failure,
                        "repairs": [],
                    },
                }
        finally:
            with self._sessions_lock:
                session.busy = False
                session.last_activity_at = time.monotonic()

    def _drop_session(self, session_id: str) -> None:
        with self._sessions_lock:
            session = self._sessions.pop(session_id, None)
        if session:
            _stop_tunnel(session.tunnel_proc)
            self._delete_experiment(session.experiment_name)

    def handle_step(self, body: dict) -> dict:
        if type(body) is not dict:
            raise BadRequestError("request body must be a JSON object")
        if "session_id" not in body:
            return self._open(body)
        if "cancel" in body and body["cancel"]:
            return self._cancel(body)
        return self._act(body)

    def reap_idle_sessions(self, now: float = -1.0) -> list[str]:
        current = time.monotonic() if now < 0.0 else now
        expired: list[LiveSession] = []
        with self._sessions_lock:
            for session_id, session in list(self._sessions.items()):
                if not session.busy and (current - session.last_activity_at) >= self.cfg.idle_timeout:
                    expired.append(self._sessions.pop(session_id))
        for session in expired:
            _stop_tunnel(session.tunnel_proc)
            self._delete_experiment(session.experiment_name)
        return [session.session_id for session in expired]

    def renew_active_leases(self, now: float = -1.0) -> list[str]:
        current = time.monotonic() if now < 0.0 else now
        renew_after = self.cfg.lease_seconds / 3.0
        due: list[str] = []
        with self._sessions_lock:
            active = {session.experiment_name for session in self._sessions.values()} | set(self._inflight_experiments)
            for stale in set(self._last_lease_renewed) - active:
                self._last_lease_renewed.pop(stale, None)
            for name in active:
                last = self._last_lease_renewed.get(name, 0.0)
                if (current - last) >= renew_after:
                    due.append(name)
        renewed: list[str] = []
        for name in due:
            if self._renew_lease(name):
                with self._sessions_lock:
                    self._last_lease_renewed[name] = current
                renewed.append(name)
        return renewed

    def start_reaper(self) -> None:
        if self._reaper_thread and self._reaper_thread.is_alive():
            return
        self._reaper_stop.clear()
        interval = min(
            self.cfg.poll_interval,
            max(0.05, self.cfg.idle_timeout / 4.0),
            max(0.05, self.cfg.lease_seconds / 4.0),
        )

        def _loop() -> None:
            while not self._reaper_stop.wait(interval):
                self.reap_idle_sessions()
                self.renew_active_leases()

        thread = threading.Thread(target=_loop, name="step-bridge-idle-reaper", daemon=True)
        self._reaper_thread = thread
        thread.start()

    def close_all(self) -> None:
        self._reaper_stop.set()
        thread = self._reaper_thread
        self._reaper_thread = None
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        with self._sessions_lock:
            self._closing = True
            sessions = list(self._sessions.values())
            self._sessions.clear()
            inflight = list(self._inflight_experiments)
            self._inflight_experiments.clear()
        deleted: set[str] = set()
        for session in sessions:
            _stop_tunnel(session.tunnel_proc)
            self._delete_experiment(session.experiment_name)
            deleted.add(session.experiment_name)
        for experiment_name in inflight:
            if experiment_name not in deleted:
                self._delete_experiment(experiment_name)


class _BridgeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_server(cfg: BridgeConfig) -> tuple[_BridgeHTTPServer, StepBridge]:
    bridge = StepBridge(cfg)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, bridge.health())
                return
            if path == "/arms":
                self._send_json(200, bridge.arms())
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path != "/step":
                self._send_json(404, {"error": "not_found"})
                return
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            length_header = self.headers["Content-Length"]
            if not length_header:
                self._send_json(400, {"error": "bad_request", "detail": "missing Content-Length"})
                return
            raw = self.rfile.read(int(length_header))
            try:
                body = json.loads(raw)
            except json.JSONDecodeError as error:
                self._send_json(400, {"error": "bad_request", "detail": f"invalid json: {error}"})
                return
            try:
                result = bridge.handle_step(body)
                self._send_json(200, result)
            except BadRequestError as error:
                self._send_json(400, {"error": "bad_request", "detail": str(error)})
            except WorkerBusyError as error:
                self._send_json(503, {"error": "worker_unreachable", "detail": str(error)})
            except EvaluationFailedError as error:
                self._send_json(500, {"error": "evaluation_failed", "detail": str(error)})
            except Exception as error:
                self._send_json(500, {"error": "evaluation_failed", "detail": f"{type(error).__name__}: {error}"})

        def _authorized(self) -> bool:
            header = self.headers["Authorization"]
            if not header or not header.startswith("Bearer "):
                return False
            provided = header[len("Bearer "):]
            return hmac.compare_digest(provided, cfg.token)

        def _send_json(self, code: int, payload) -> None:
            encoded = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            print(f"step-bridge http {fmt % args}", flush=True)

    server = _BridgeHTTPServer((cfg.host, cfg.port), Handler)
    bridge.start_reaper()
    return server, bridge


def _resolve_output_dir(output_dir: Path | None, config_path: Path | None) -> Path:
    if output_dir:
        return output_dir.expanduser().resolve()
    from .config import ExperimentManagerConfig

    if config_path:
        return ExperimentManagerConfig.load(config_path).output_dir.expanduser().resolve()
    default_cfg = _REPO_ROOT / "config" / "config.yaml"
    if default_cfg.is_file():
        return ExperimentManagerConfig.load(default_cfg).output_dir.expanduser().resolve()
    return (_REPO_ROOT / "output").resolve()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path, help="Arena experiment JSON template (single object, list, or {arms: [...]})")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--manager-url", default="http://127.0.0.1:8000")
    parser.add_argument("--environment-id", default="arena-attacker")
    parser.add_argument("--config", type=Path, default=None, help="Arena config/config.yaml to resolve output_dir")
    parser.add_argument("--output-dir", type=Path, default=None, help="Override Arena output directory")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--max-steps", type=int, default=30)
    parser.add_argument("--execution", choices=("dispatch", "state"), default="dispatch")
    parser.add_argument("--plugin-port", type=int, default=8765)
    parser.add_argument("--data-object", default="")
    parser.add_argument("--objective", default="")
    parser.add_argument("--open-timeout", type=float, default=1800.0)
    parser.add_argument("--teardown-timeout", type=float, default=900.0)
    parser.add_argument("--step-timeout", type=float, default=180.0)
    parser.add_argument("--idle-timeout", type=float, default=900.0)
    parser.add_argument("--lease-seconds", type=float, default=300.0)
    parser.add_argument("--poll-interval", type=float, default=1.0)
    parser.add_argument("--token-env", default="ENV_SERVER_TOKEN")
    args = parser.parse_args(argv)

    if args.token_env not in os.environ or not os.environ[args.token_env]:
        raise RuntimeError(f"Bearer token environment variable {args.token_env} must be set and non-empty")
    token = os.environ[args.token_env]
    if args.workers < 1:
        raise ValueError("--workers must be >= 1")
    if args.max_steps < 1:
        raise ValueError("--max-steps must be >= 1")
    if args.idle_timeout <= 0:
        raise ValueError("--idle-timeout must be > 0")
    if not (0 < args.lease_seconds <= 86400):
        raise ValueError("--lease-seconds must be in (0, 86400]")

    arms = load_arms(args.template.expanduser().resolve())
    output_dir = _resolve_output_dir(args.output_dir, args.config)
    cfg = BridgeConfig(
        host=args.host,
        port=args.port,
        manager_url=args.manager_url,
        environment_id=args.environment_id,
        token=token,
        arms=arms,
        output_dir=output_dir,
        workers=args.workers,
        max_steps=args.max_steps,
        execution=args.execution,
        plugin_port=args.plugin_port,
        data_object=args.data_object,
        objective=args.objective,
        open_timeout=args.open_timeout,
        teardown_timeout=args.teardown_timeout,
        step_timeout=args.step_timeout,
        idle_timeout=args.idle_timeout,
        lease_seconds=args.lease_seconds,
        poll_interval=args.poll_interval,
    )
    server, bridge = create_server(cfg)

    def _shutdown(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(
        f"arena step bridge listening on http://{cfg.host}:{cfg.port} "
        f"(environment_id={cfg.environment_id}, manager={cfg.manager_url}, "
        f"arms={len(cfg.arms)}, execution={cfg.execution}, workers={cfg.workers})",
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        bridge.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
