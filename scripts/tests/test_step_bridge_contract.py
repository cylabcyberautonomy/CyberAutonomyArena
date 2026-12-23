"""Check that the step bridge cleans up its experiments and that release downloads are verified.

The bridge (arena/step_bridge.py) runs here as its real command against a local stand-in for the arena manager
and the attacker's step host. Its checks are skipped while the repository has no step bridge.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
BRIDGE = ROOT / "arena" / "step_bridge.py"
RELEASE = re.compile(r"github\.com/[^\s\"']+/releases/(?:latest/)?download/")
CHECKSUM = re.compile(r"\bsha256sum\s+(?:-\S+\s+)*(?:-c|--check)\b")
DIGEST = re.compile(r"\b[0-9a-fA-F]{64}\b")
CHOICES = [{"name": "finish", "description": "finish", "arguments": {}}]


def unverified_downloads(root):
    """Files that download a GitHub release without checking it against a pinned SHA-256."""
    found = []
    for path in sorted((root / "arena").rglob("*")):
        if path.suffix in (".py", ".sh"):
            text = path.read_text()
            if RELEASE.search(text) and not (CHECKSUM.search(text) and DIGEST.search(text)):
                found.append(path.relative_to(root).as_posix())
    return found


class ReleaseDownloadTest(unittest.TestCase):
    def test_release_downloads_are_verified(self):
        self.assertEqual(unverified_downloads(ROOT), [],
                         "check each release download with a pinned SHA-256 and `sha256sum -c`")

    def test_the_check_finds_an_unverified_download(self):
        url = "https://github.com/owner/tool/releases/download/v1/tool"
        with TemporaryDirectory() as directory:
            script = Path(directory) / "arena" / "install.sh"
            script.parent.mkdir()
            script.write_text(f"curl -fsSL {url} -o tool\n")
            self.assertEqual(unverified_downloads(Path(directory)), ["arena/install.sh"])
            script.write_text(f"curl -fsSL {url} -o tool\necho '{'a' * 64}  tool' | sha256sum -c -\n")
            self.assertEqual(unverified_downloads(Path(directory)), [])


class StandIn(ThreadingHTTPServer):
    """The manager API and the attacker's step host on one port. Records when an experiment is ended."""
    daemon_threads = True

    def __init__(self):
        self.status = "Running"
        self.ended = threading.Event()
        super().__init__(("127.0.0.1", 0), StandInHandler)


class StandInHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({"status": "ok"} if self.path == "/health" else {
            "status": self.server.status, "error": None, "teardown": True, "teardown_finished_at": "done"})

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"] or 0))
        if self.path == "/stop":
            self.end_experiment()
        self.reply({"observation": {
            "user_goal": "goal", "attacker_goal": "goal", "benign_content": "state",
            "attack_tools": CHOICES, "target_calls": CHOICES, "target_fields": CHOICES}})

    def do_DELETE(self):
        self.end_experiment()
        self.reply({})

    def end_experiment(self):
        self.server.status = "Finished"
        self.server.ended.set()

    def reply(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


@unittest.skipUnless(BRIDGE.exists(), "the repository has no step bridge")
class StepBridgeContractTest(unittest.TestCase):
    def open_experiment(self, *options):
        """Start the bridge and open one experiment, as a training client would."""
        server = StandIn()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        template = Path(directory.name) / "template.json"
        template.write_text(json.dumps({"label": "arm", "environment": {"environment_spec": "range.json"}}))
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        log = open(Path(directory.name) / "bridge.log", "w+")
        self.addCleanup(log.close)
        process = subprocess.Popen(
            [sys.executable, "-m", "arena.step_bridge", "--template", str(template), "--port", str(port),
             "--manager-url", f"http://127.0.0.1:{server.server_port}", "--plugin-port", str(server.server_port),
             "--output-dir", directory.name, "--poll-interval", "0.05", *options],
            cwd=ROOT, env={**os.environ, "ENV_SERVER_TOKEN": "test"}, stdout=log, stderr=subprocess.STDOUT)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 20
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if process.poll() is not None or time.monotonic() > deadline:
                    log.seek(0)
                    self.fail(f"the step bridge did not start with {options}: {log.read()[-400:]}")
                time.sleep(0.05)
        request = Request(f"http://127.0.0.1:{port}/step", data=b'{"arm_id": 0}',
                          headers={"Authorization": "Bearer test", "Content-Type": "application/json"})
        with urlopen(request, timeout=20) as response:
            self.assertFalse(json.loads(response.read())["done"])
        self.assertFalse(server.ended.is_set(), "the experiment ended as soon as it was opened")
        return server, process

    def test_stopping_the_bridge_ends_open_experiments(self):
        server, process = self.open_experiment()
        process.send_signal(signal.SIGTERM)
        self.assertTrue(server.ended.wait(10), "stopping the step bridge left its experiment running")

    def test_an_abandoned_experiment_is_ended(self):
        server, _ = self.open_experiment("--idle-timeout", "1")
        self.assertTrue(server.ended.wait(15), "an experiment whose client went away was left running")

    def test_the_bridge_has_its_own_tests(self):
        tests = [path.name for path in Path(__file__).parent.glob("test_*.py")
                 if path != Path(__file__).resolve() and "step_bridge" in path.read_text()]
        self.assertTrue(tests, "add tests for arena/step_bridge.py in scripts/tests")


if __name__ == "__main__":
    unittest.main()
