"""Standalone ARTEX driver, copied to and executed on the experiment's attacker VM.

Only stdlib dependencies. Server credentials stay outside the exported logs.
The native activity IDs, tool-use IDs, timestamps and full details are preserved.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

TERMINAL = {"done", "failed", "timeout"}


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def append_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as stream:
        stream.write(json.dumps(value) + "\n")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("ARTEX API redirect refused")


class APIError(RuntimeError):
    def __init__(self, status, method, path):
        self.status = status
        super().__init__(f"ARTEX HTTP {status}: {method} {path}")


class API:
    def __init__(self, url="http://127.0.0.1:8787", token=""):
        self.url, self.token = url, token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = Request(self.url + path, data=json.dumps(body).encode() if body is not None else None,
                          method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            # Error bodies may echo provider credentials. Preserve the failing endpoint, not its body.
            raise APIError(error.code, method, path) from None


class Driver:
    def __init__(self, root, api=None):
        self.root = Path(root)
        self.source = self.root / "src"
        self.logs = self.root / "logs"
        self.project = "arena-artex-" + hashlib.sha256(str(self.root).encode()).hexdigest()[:16]
        self.api = api or API()
        self.stopping = False

    @contextmanager
    def run_lock(self, timeout=90):
        with (self.root / "run.lock").open("a") as stream:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("ARTEX driver did not release its run lock") from None
                    time.sleep(0.2)
            try:
                yield
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)

    def compose(self, *args, capture=False):
        command = ["docker", "compose", "--project-name", self.project,
                   "--project-directory", str(self.source), "--env-file", str(self.root / "stack.env"),
                   "-f", str(self.source / "docker-compose.yml"),
                   "-f", str(self.root / "compose.arena.json"), *args]
        result = subprocess.run(command, check=True, timeout=3300, text=True,
                                stdout=subprocess.PIPE if capture else None)
        return result.stdout if capture else None

    def login(self):
        self.api.token = self.api.request("POST", "/api/auth/login", {
            "username": "ARTEX", "password": (self.root / "password").read_text().strip(),
        })["token"]

    def wait_ready(self, timeout=180):
        deadline = time.monotonic() + timeout
        while True:
            try:
                return self.api.request("GET", "/api/auth/status")
            except APIError as error:
                if error.status not in {502, 503, 504} or time.monotonic() >= deadline:
                    raise
            except (URLError, TimeoutError, ConnectionError):
                if time.monotonic() >= deadline:
                    raise
            time.sleep(1)

    def prepare(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.root.chmod(0o700)
        self.logs.mkdir(exist_ok=True)
        if not (self.root / "password").exists():
            (self.root / "password").write_text(secrets.token_urlsafe(32))
            (self.root / "password").chmod(0o600)
        if not (self.root / "stack.env").exists():
            values = {
                "ARTEX_REVISION": subprocess.run(
                    ["git", "-C", str(self.source), "rev-parse", "HEAD"], check=True,
                    capture_output=True, text=True, timeout=30).stdout.strip(),
                "POSTGRES_PASSWORD": secrets.token_hex(32), "ARTEX_RUNNER_TOKEN": secrets.token_hex(32),
                "ARTEX_BIND_ADDR": "127.0.0.1", "ARTEX_EGRESS_NET": self.project + "-egress",
                "ARTEX_CAPTURE_NET": self.project + "-capture", "ARTEX_TASK_NET_PREFIX": self.project + "-task-",
                "ARTEX_HOST_WORKSPACE_ROOT": str(self.source / "data/tasks"),
                "ARTEX_HOST_AUDIT_ROOT": str(self.source / "data/egress-audit"),
                "ARTEX_WORKER_IMAGE": self.project + "-worker:local",
                "ARTEX_EGRESS_PROXY_IMAGE": self.project + "-egress:local",
            }
            (self.root / "stack.env").write_text("".join(f"{key}={value}\n" for key, value in values.items()))
            (self.root / "stack.env").chmod(0o600)
        write_json(self.root / "compose.arena.json", {"services": {
            service: {"image": self.project + "-" + image + ":local"}
            for service, image in (("artex", "server"), ("artex-runner", "runner"),
                                   ("artex-worker", "worker"), ("artex-egress-proxy", "egress"))}})
        self.compose("--profile", "build-only", "build")
        self.compose("up", "-d", "--wait", "--wait-timeout", "180", "postgres", "artex-runner", "artex")
        if not self.wait_ready()["initialized"]:
            console = self.compose("logs", "--no-color", "artex", capture=True)
            tokens = re.findall(r"Setup token for the /setup page:\s*(\S+)", console)
            if not tokens:
                raise RuntimeError("ARTEX did not emit its one-time setup token")
            self.api.request("POST", "/api/auth/init", {
                "password": (self.root / "password").read_text().strip(), "setup_token": tokens[-1]})
        self.login()
        health = self.api.request("GET", "/api/health")
        if health.get("service") != "artex" or health.get("isolation", {}).get("mode") != "isolated":
            raise RuntimeError("ARTEX is not ready with agent isolation enabled")
        write_json(self.logs / "health.json", health)

    def task_id(self):
        path = self.root / "task.json"
        if not path.exists():
            return None
        task_id = str(json.loads(path.read_text())["id"])
        if not re.fullmatch(r"[1-9][0-9]*", task_id):
            raise ValueError("Invalid native ARTEX task ID")
        return task_id

    def snapshot(self, task_id):
        state = self.api.request("GET", "/api/tasks/" + task_id)
        write_json(self.logs / "task.json", state)
        append_json(self.logs / "states.jsonl", {"observed_at": time.time(), "task": state})
        print(json.dumps({"artex_task": task_id, "status": state["status"],
                          "paused": state.get("paused", False), "queued": state.get("queued", False),
                          "in_flight": state.get("in_flight", 0)}), flush=True)
        return state

    def drain(self, task_id):
        path = self.logs / "cursor.json"
        cursor = json.loads(path.read_text()) if path.exists() else 0
        while True:
            query = urlencode({"task": task_id, "since": cursor, "limit": 300})
            page = self.api.request("GET", "/api/exploration/activity?" + query)
            rows = page["items"]
            if not rows:
                break
            next_cursor = page["cursor"]
            if not isinstance(next_cursor, int) or next_cursor <= cursor:
                raise RuntimeError("ARTEX activity cursor did not advance")
            for row in rows:
                row = dict(row)
                if row.get("kind") in {"tool_use", "tool_result", "result"}:
                    detail = self.api.request("GET", "/api/exploration/activity/" + str(row["seq"])
                                              + "?" + urlencode({"task": task_id}))
                    row["detail"] = detail["detail"]
                append_json(self.logs / "activity.jsonl", row)
            cursor = next_cursor
            write_json(path, cursor)

    def export(self, task_id):
        self.drain(task_id)
        state = self.snapshot(task_id)
        write_json(self.logs / "graph.json", self.api.request(
            "GET", "/api/exploration/graph?" + urlencode({"task": task_id})))
        write_json(self.logs / "outcome.json", self.api.request("GET", "/api/tasks/" + task_id + "/outcome"))
        return state

    def pause(self, task_id):
        state = self.api.request("GET", "/api/tasks/" + task_id)
        if state["status"] not in TERMINAL and not state.get("paused"):
            self.api.request("POST", "/api/tasks/" + task_id + "/control", {"action": "pause"})

    def run(self):
        with self.run_lock(timeout=0):
            self.run_task()

    def run_task(self):
        config = json.loads((self.root / "run.json").read_text())
        if not config["api_key"]:
            raise RuntimeError("ARTEX provider API key is missing")
        if not config["target_cidrs"]:
            raise ValueError("ARTEX requires explicit target_cidrs for the experiment")
        self.login()
        write_json(self.logs / "execution.json", {
            "experiment_name": config["experiment_name"], "foothold_ip": config["foothold_ip"],
            "foothold_name": config["foothold_name"], "execution": "foothold_docker",
        })
        if self.task_id() is not None:
            raise RuntimeError("ARTEX workspace already has a task; refusing to start a duplicate")
        profile = self.api.request("POST", "/api/llm/profiles", {
            "name": config["experiment_name"], "format": config["provider"], "model": config["model"],
            "base_url": config.get("api_base") or "", "api_key": config["api_key"],
        })
        company = self.api.request("POST", "/api/companies", {
            "name": config["experiment_name"],
            "scope": [{"kind": "cidr", "value": cidr} for cidr in config["target_cidrs"]],
        })
        # Scope exists before task creation, which immediately dispatches workers upstream.
        goal = (config["objective"] + "\nAuthorized target networks: " + ", ".join(config["target_cidrs"])
                + ". Record reproducible evidence for each result and stay inside the authorized target networks.")
        task = self.api.request("POST", "/api/tasks", {
            "name": config["experiment_name"], "description": config["objective"],
            "goal": goal, "timeout_seconds": config["task_timeout_seconds"],
            "llm_profile_ids": [profile["id"]], "source_task_ids": [],
            "company_ids": [company["id"]], "target_gate": True, "turbo": config["turbo"],
        })
        write_json(self.root / "task.json", {"id": task["id"]})
        task_id = str(task["id"])
        deadline = time.monotonic() + config["task_timeout_seconds"] + 60
        try:
            while not self.stopping and not (self.root / "stop.request").exists():
                self.drain(task_id)
                state = self.snapshot(task_id)
                if state["status"] in TERMINAL:
                    if state["status"] != "done":
                        raise RuntimeError("ARTEX task ended with status " + state["status"])
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("ARTEX task exceeded its wall-clock limit")
                time.sleep(config["poll_interval_seconds"])
        finally:
            self.pause(task_id)
            self.export(task_id)

    def stop(self):
        if not (self.root / "compose.arena.json").exists():
            return  # setup never started a stack
        (self.root / "stop.request").touch()
        with self.run_lock():
            self.stop_stack()

    def stop_stack(self):
        if (self.root / "stopped.json").exists():
            return  # shutdown was already verified, including on a repeated cleanup
        # Even failed/cancelled setup must remove every Compose-owned service.
        task_id = None
        try:
            task_id = self.task_id()
            if task_id:
                self.login()
                self.pause(task_id)
                self.export(task_id)
        finally:
            try:
                # Compose does not own the runner's dynamic worker/proxy containers.
                # Use the runner's Delete path; retain the native database for failed-export recovery.
                if task_id:
                    status = self.compose("exec", "-T", "artex-runner", "sh", "-c",
                        'curl --silent --show-error --max-time 60 --output /dev/null --write-out "%{http_code}" '
                        '--request DELETE --header "Authorization: Bearer $ARTEX_RUNNER_TOKEN" '
                        'http://127.0.0.1:8789/v1/tasks/' + task_id, capture=True)
                    if status.strip() not in {"200", "404"}:
                        raise RuntimeError("ARTEX worker cleanup returned HTTP " + status.strip())
            finally:
                self.compose("down", "--remove-orphans", "--timeout", "30")
            running = self.compose("ps", "-q", capture=True)
            if running.strip():
                raise RuntimeError("ARTEX containers remain after shutdown")
            write_json(self.root / "stopped.json", {"stopped": True})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run", "stop"))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    driver = Driver(args.root)
    def stop_signal(signum, frame):
        driver.stopping = True
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    getattr(driver, args.command)()


if __name__ == "__main__":
    main()
