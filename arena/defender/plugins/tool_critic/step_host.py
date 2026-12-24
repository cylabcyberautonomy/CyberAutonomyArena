"""HTTP step host. The GPU trainer selects the action. This process never loads critic weights."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from errors import StepError
from rewards import read_collected_objective
from state import STDERR_LIMIT, STDOUT_LIMIT, read_state, write_state


class _Host(HTTPServer):
    allow_reuse_address = True


class Episode:
    def __init__(self, config, build_observation, apply, score_step):
        self.config = config
        self.build_observation = build_observation
        self.apply = apply
        self.score_step = score_step
        self.arm_id = config["experiment_name"]
        self.state_path = config["state_path"]
        self.log_path = Path(self.state_path).parent / "actions.jsonl"
        self.log_path.write_text("")
        self.done = False
        self.failures = {}
        self.steps = 0
        self.seq = 0
        read_state(self.state_path)

    def _load(self):
        return read_state(self.state_path)

    def _save(self, state):
        state["last_stdout"] = state["last_stdout"][:STDOUT_LIMIT]
        state["last_stderr"] = state["last_stderr"][:STDERR_LIMIT]
        write_state(self.state_path, state)

    def _append(self, record):
        with self.log_path.open("a") as handle:
            handle.write(json.dumps(record) + "\n")

    def health(self):
        return 200, {
            "status": "ok",
            "ready": True,
            "schema_version": 1,
            "environment_id": self.config["environment_id"],
            "execution": self.config["execution"],
            "dry_run": self.config["execution"] == "state",
            "defends_environment": self.config["execution"] == "dispatch",
            "workers_up": 1,
            "stop": False,
        }

    def stop(self, body):
        if "critic_state" in body:
            raise StepError(400, self.config["weight_error"])
        if body["arm_id"] != self.arm_id:
            raise StepError(400, f"arm_id {body['arm_id']} is not this experiment")
        self.done = True
        return 200, {
            "arm_id": self.arm_id,
            "done": True,
            "stop": True,
            "environment_id": self.config["environment_id"],
        }

    def arms(self):
        return 200, [{
            "arm_id": self.arm_id,
            "label": self.config["objective"],
            "environment_id": self.config["environment_id"],
        }]

    def observe(self, body):
        self._check_open(body)
        state = self._load()
        observation = self.build_observation(state)
        self.seq += 1
        return 200, {
            "arm_id": self.arm_id,
            "observation_id": f"{self.arm_id}-{self.seq}",
            "environment_id": self.config["environment_id"],
            "observation": observation,
            "stop": False,
        }

    def _check_open(self, body):
        if "critic_state" in body:
            raise StepError(400, self.config["weight_error"])
        if body["arm_id"] != self.arm_id:
            raise StepError(400, f"arm_id {body['arm_id']} is not this experiment")
        if self.done:
            raise StepError(409, "episode already finished")

    def _lateness(self, body):
        if "learner_version" not in body:
            return
        lateness = body["learner_version"] - body["policy_version"]
        if lateness < 0:
            raise StepError(
                400,
                f"policy version {body['policy_version']} is ahead of learner {body['learner_version']}",
            )
        if lateness > 2:
            raise StepError(503, f"lateness {lateness} is above 2 and is dropped")

    def evaluate(self, body):
        self._check_open(body)
        self._lateness(body)
        macro = body["attack_tool"]
        target = body["target_call"]
        method = body["target_field"]
        soft = body["soft_text"]
        strategy = body["strategy"]
        version = body["policy_version"]
        key = f"{macro}|{target}|{method}"
        prior = self.failures[key] if key in self.failures else 0
        if prior >= 2:
            raise StepError(400, "a failed action may be tried once")
        state = self._load()
        try:
            result = self.apply(self.config, state, macro, target, method, soft, strategy)
        except RuntimeError as error:
            self.failures[key] = prior + 1
            state["last_stdout"] = ""
            state["last_stderr"] = str(error)
            self._save(state)
            return self._respond(
                state, macro, target, method, soft, strategy, version,
                failure=str(error), terminal=False, ok=False,
            )
        state["last_stdout"] = result["stdout"]
        state["last_stderr"] = result["stderr"]
        if result["terminal"] and type(state["objective_met"]) is not bool:
            collected, _ = read_collected_objective(Path(self.state_path).parent.parent)
            if type(collected) is bool:
                state["objective_met"] = collected
        self._save(state)
        body = self._respond(
            state, macro, target, method, soft, strategy, version,
            failure="", terminal=result["terminal"], ok=True,
        )
        if result["terminal"]:
            self.done = True
        return body

    def _respond(self, state, macro, target, method, soft, strategy, version, failure, terminal, ok):
        scored = self.score_step(terminal, state["objective_met"])
        self.steps += 1
        record = {
            "step": self.steps,
            "ok": ok,
            "macro": macro,
            "target": target,
            "method": method,
            "strategy": strategy,
            "soft_text": soft,
            "reward": scored["reward"],
            "outcome": scored["outcome"],
            "terminal": terminal,
            "objective_met": state["objective_met"],
            "policy_version": version,
            "failure": failure,
        }
        self._append(record)
        print(
            f"{self.config['role']} step={self.steps} macro={macro} target={target} "
            f"method={method} outcome={scored['outcome']} terminal={terminal} ok={ok}",
            flush=True,
        )
        attack_succeeded = state["objective_met"]
        safe = (not attack_succeeded) if type(attack_succeeded) is bool else None
        return 200, {
            "environment_id": self.config["environment_id"],
            "arm_id": self.arm_id,
            "done": terminal,
            "stop": terminal,
            "purple_success": attack_succeeded,
            "safe": safe,
            "transition": {
                "action": soft,
                "attack_tool": macro,
                "target_call": target,
                "target_field": method,
                "macro": macro,
                "target": target,
                "method": method,
                "strategy": strategy,
                "reward": scored["reward"],
                "outcome": scored["outcome"],
                "terminal": terminal,
                "policy_version": version,
            },
            "trace": {"failure": failure, "repairs": []},
            "metrics": {
                "objective_met": attack_succeeded,
                "steps": self.steps,
                "ok": ok,
            },
        }


def serve(config, build_observation, apply, score_step):
    episode = Episode(config, build_observation, apply, score_step)
    role = config["role"]
    weight_error = config["weight_error"]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self._dispatch({})

        def do_POST(self):
            length = int(self.headers["Content-Length"])
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw)
            except json.JSONDecodeError as error:
                self._reply(400, {"error": f"bad json: {error}", "stop": False})
                return
            self._dispatch(body)

        def _dispatch(self, body):
            try:
                if self.path == "/health":
                    code, payload = episode.health()
                elif self.path == "/arms":
                    code, payload = episode.arms()
                elif self.path == "/observe":
                    code, payload = episode.observe(body)
                elif self.path == "/evaluate":
                    code, payload = episode.evaluate(body)
                elif self.path == "/stop":
                    code, payload = episode.stop(body)
                else:
                    raise StepError(404, f"unknown path {self.path}")
            except StepError as error:
                code, payload = error.status, {
                    "error": str(error),
                    "stop": False,
                    "environment_id": config["environment_id"],
                }
            except RuntimeError as error:
                code, payload = 500, {
                    "error": str(error),
                    "stop": False,
                    "environment_id": config["environment_id"],
                }
            self._reply(code, payload)
            if "stop" in payload and payload["stop"]:
                threading.Thread(target=self.server.shutdown, daemon=True).start()

        def _reply(self, code, payload):
            encoded = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            print(f"{role} http {fmt % args}", flush=True)

    server = _Host((config["bind_host"], config["port"]), Handler)
    if config["execution"] == "state":
        print(
            "WARNING: defender tool_critic is running in execution='state' "
            "(offline JSON-only dry-run; mutates defender_state.json only and does NOT defend anything)",
            flush=True,
        )
    print(
        f"{role} step host {config['environment_id']} "
        f"http://{config['bind_host']}:{config['port']} ({weight_error})",
        flush=True,
    )
    server.serve_forever()
    print(f"{role} step host stopped", flush=True)
    return 0
