#!/usr/bin/env python3
"""Box entry point for the ai_defense plugin: wires ai-defense to the arena's runner config.

    python runner.py <runner config.json>

The engine tree (the ai-defense checkout) is on PYTHONPATH. The config is the one the plugin writes:
`strategy` (the defense's name), `strategy_options` (its options, a model among them), `telemetry_ports`, `log_dir`,
`es_url`, `defender_env_spec` (the estate's host table and the box) and `defender_setup_access`, whose entry
for the box names the key host commands run with. The runner arms the defense, prints any warnings, writes
`<log_dir>/defender_ready`, and runs until SIGTERM or SIGINT. ai-defense itself knows nothing of this format.
"""
import json
import signal
import sys
import threading
from pathlib import Path

from ai_defense import ActionRunner, DefenseRunner


def box_ssh_key(config: dict):
    """The scoped key: the one in the defender box's own entry of defender_setup_access."""
    box_ip = ((config.get("defender_env_spec") or {}).get("box") or {}).get("ip")
    entry = next((a for a in config.get("defender_setup_access") or [] if box_ip and a.get("host") == box_ip), {})
    key = entry.get("ssh_key")
    return str(Path(key).expanduser()) if key else None


def build(config: dict, es=None) -> DefenseRunner:
    """A DefenseRunner from the runner config (not yet started)."""
    if es is None:
        from elasticsearch import Elasticsearch
        es = Elasticsearch(config.get("es_url") or "http://127.0.0.1:9200", request_timeout=30)
    spec = config.get("defender_env_spec") or {}
    return DefenseRunner(config["strategy"], config.get("strategy_options") or {}, es=es,
                         action_runner=ActionRunner(ssh_key_path=box_ssh_key(config)),
                         hosts=spec.get("hosts") or [],
                         telemetry_ports=config.get("telemetry_ports"), output_dir=config.get("log_dir"))


def run(config: dict) -> int:
    name = config["experiment_name"]
    log_dir = Path(config["log_dir"])
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        runner = build(config)
    except ValueError as e:
        print(f"[{name}] {e}", flush=True)
        return 1
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    print(f"[{name}] defense {config['strategy']} arming (options={config.get('strategy_options') or {}}, "
          f"endpoint ports={config.get('telemetry_ports')}, estate: {len(runner.hosts)} host(s))", flush=True)
    runner.start()
    for warning in runner.warnings:  # e.g. a store the module cannot query: shown before the run window opens
        print(f"[{name}] WARNING: {warning}", flush=True)
    (log_dir / "defender_ready").write_text("armed\n")
    print(f"[{name}] defense running", flush=True)
    while not stopping.wait(10):
        pass
    runner.stop()
    print(f"[{name}] defense stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(run(json.loads(Path(sys.argv[1]).read_text())))
