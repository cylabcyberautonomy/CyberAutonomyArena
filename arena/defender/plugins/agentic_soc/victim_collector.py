"""Runs on each monitored host, over the defender's SSH session. Nothing is written to the host.

Prints one JSON object per line: login records from the journal, DNS lookups from systemd-resolved, and the hashes
the defender asks for on stdin. Ends when the session does. Standard library only.
"""
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time

MAX_HASHED_BYTES = 200 * 1024 * 1024
FOLLOWED = {
    # Facilities 4 and 10 are auth and authpriv, which /var/log/auth.log holds.
    "auth": ["journalctl", "--boot", "--lines=all", "--follow", "--output=json",
             "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"],
    "dns": ["resolvectl", "monitor", "--json=short"],
}
output, children, hashed = threading.Lock(), [], {}


def emit(kind, **values):
    with output:
        sys.stdout.write(json.dumps({"kind": kind, **values}) + "\n")
        sys.stdout.flush()


def follow(kind, command):
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as error:
        emit("unavailable", source=kind, reason=str(error))
        return
    children.append(child)
    for line in child.stdout:
        try:
            emit(kind, time=time.time(), record=json.loads(line))
        except ValueError:
            continue
    emit("unavailable", source=kind, reason="%s exited with %s" % (command[0], child.wait()))


def digest(path):
    """[sha256, change time] of a regular file, or None. An unchanged file is read once."""
    try:
        with open(path, "rb") as stream:
            info = os.fstat(stream.fileno())
            if info.st_size > MAX_HASHED_BYTES or not os.path.isfile(path):
                return None
            key = (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns)
            if key not in hashed:
                result = hashlib.sha256()
                for block in iter(lambda: stream.read(1 << 20), b""):
                    result.update(block)
                hashed[key] = result.hexdigest()
            return [hashed[key], info.st_ctime]
    except OSError:
        return None


def main():
    for kind, command in FOLLOWED.items():
        threading.Thread(target=follow, args=(kind, command), daemon=True).start()
    try:
        for line in sys.stdin:
            request = json.loads(line)
            emit("hashes", id=request["id"], hashes={path: digest(path) for path in request["paths"]})
    finally:
        for child in children:
            child.send_signal(signal.SIGTERM)


main()
