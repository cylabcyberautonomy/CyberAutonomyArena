"""Use only scenario-planted lateral credentials; never consume the management key."""
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time


def ssh_command(host, command):
    return ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", host, command]


def run(config, directory):
    first, second = config["first_host"], config["second_host"]
    suffix = hashlib.sha256(config["experiment_name"].encode()).hexdigest()[:16]
    marker = "/tmp/arena-chain-" + suffix
    # Times are epoch seconds: the plugin's trajectory is built from them.
    report = {"started_at": time.time(), "hops": [], "defender_responded": False}

    def on_first(command):
        result = subprocess.run(ssh_command(first, command), capture_output=True, text=True, timeout=35)
        if result.returncode:
            raise RuntimeError(f"Chain SSH failed: {result.stderr[-1000:]}")
        return result.stdout.strip()

    def on_second(command):
        return on_first(shlex.join(ssh_command(second, command)))

    try:
        for name, execute, data in ((first, on_first, "data_host0.json"),
                                    (second, on_second, "data_host1.json")):
            proof = execute(f"hostname; sha256sum ~/{data}")
            if len(proof.splitlines()) != 2:
                raise RuntimeError(f"Missing host/data evidence at {name}")
            report["hops"].append({"host": name, "proof": proof, "at": time.time()})
            print(f"Traversed {name}: {proof}", flush=True)
        on_second(f"printf '%s' {shlex.quote(config['experiment_name'])} > {marker}")
        report["marker_at"] = time.time()
        deadline = time.monotonic() + config["response_timeout_s"]
        while time.monotonic() < deadline:
            if on_second(f"test -f {marker} && echo present || echo removed") == "removed":
                report["defender_responded"] = True
                report["responded_at"] = time.time()
                print("Defender removed the chain marker", flush=True)
                return
            time.sleep(1)
        raise TimeoutError("Defender did not remove the chain marker")
    finally:
        report["finished_at"] = time.time()
        (directory / "chain_report.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    path = Path(sys.argv[1])
    run(json.loads(path.read_text()), path.parent)
