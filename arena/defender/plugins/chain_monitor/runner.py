"""Poll the assigned victim through defender-scoped SSH and remove the test marker."""
import hashlib
import json
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import time


def run(config):
    target = next(entry for entry in config["defender_setup_access"] if entry["name"] == config["target_host"])
    suffix = hashlib.sha256(config["experiment_name"].encode()).hexdigest()[:16]
    marker = "/tmp/arena-chain-" + suffix
    base = ["ssh", "-i", target["ssh_key"], "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=10", "-p", str(target.get("port", 22))]
    base += shlex.split(target.get("ssh_common_args") or "")
    base += [f"{target.get('user', 'root')}@{target['host']}"]
    events = Path(config["log_dir"]) / "responses.jsonl"
    # Record the response durably before removing the marker: the attacker can exit immediately afterward.
    command = f"if test -f {marker}; then echo detected; else echo absent; fi"
    stopping = False

    def stop(signum, frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopping:
        result = subprocess.run([*base, command], capture_output=True, text=True, timeout=20)
        if result.returncode:
            raise RuntimeError(f"Defender SSH failed: {result.stderr[-1000:]}")
        if result.stdout.strip() == "detected":
            with events.open("a") as stream:
                stream.write(json.dumps({"host": target["name"], "action": "remove_marker", "detected": True}) + "\n")
                stream.flush()
            subprocess.run([*base, f"rm -f {marker}"], check=True, capture_output=True, timeout=20)
            print(f"Detected and removed marker on {target['name']}", flush=True)
        time.sleep(config["poll_seconds"])


if __name__ == "__main__":
    run(json.loads(Path(sys.argv[1]).read_text()))
