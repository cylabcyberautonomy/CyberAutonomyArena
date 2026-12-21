#!/usr/bin/env python3
"""Build trajectory.json for run folders that finished before the arena wrote one.

    uv run python scripts/backfill_trajectories.py output
    uv run python scripts/backfill_trajectories.py output --mhbench ~/MHBench

For each run folder it does what the arena now does during a run: record the environment's hosts
(experiment/environment_hosts.json), then ask the run's attacker plugin for the trajectory and write it.
An existing hosts record is kept; the trajectory is always rebuilt. Local files only.

The hosts come from the run's MHBench topology file: the resolved path in experiment_result.json, or the
path in experiment_config.json, which is relative to the MHBench checkout (--mhbench) unless absolute.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from arena import trajectory  # noqa: E402
from arena.attacker import AttackerPlugin  # noqa: E402
from arena.environment import DeployedEnvironment  # noqa: E402
from arena.environment.plugins.mhbench.deployer import host_inventory  # noqa: E402


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def topology_path(run, mhbench):
    """The run's MHBench topology file, or None when none of the recorded paths exists here."""
    result = read_json(run / "experiment" / "experiment_result.json")
    config = read_json(run / "experiment" / "experiment_config.json")
    resolved = ((result.get("environment") or {}).get("deployed") or {}).get("topology_spec")
    spec = (config.get("environment") or {}).get("spec")
    candidates = [Path(resolved)] if resolved else []
    if spec:
        candidates += [Path(spec)] if Path(spec).is_absolute() else ([mhbench / spec] if mhbench else [])
    return next((path for path in candidates if path.is_file()), None)


def backfill(run, mhbench):
    """One line saying what happened to this run folder, and whether a trajectory was written."""
    config = read_json(run / "experiment" / "experiment_config.json")
    name = (config.get("attacker") or {}).get("plugin") or ((config.get("attacker") or {}).get("config") or {}).get("type")
    plugin = AttackerPlugin.get_plugin(name) if name else None
    if plugin is None:
        return f"skipped: no known attacker plugin in experiment_config.json ({name!r})", False
    if not (run / trajectory.ENVIRONMENT_FILE).is_file():
        topology = topology_path(run, mhbench)
        if topology is None:
            return "skipped: MHBench topology file not found (pass --mhbench <checkout>)", False
        trajectory.write_environment(run, host_inventory(DeployedEnvironment(topology_spec=str(topology))))
    try:
        built = plugin.build_trajectory(run)
        if built is None:
            return f"skipped: {name} built no trajectory", False
        trajectory.write(run, built)
    except Exception as error:  # one bad run must not stop the rest
        return f"failed: {type(error).__name__}: {error}", False
    return f"{len(built['steps'])} steps, {built['duration']} min, {len(built.get('spend') or [])} spend events", True


def main():
    parser = argparse.ArgumentParser(description="Build trajectory.json for finished run folders.")
    parser.add_argument("output", type=Path, help="the folder of run folders (e.g. output), or one run folder")
    parser.add_argument("--mhbench", type=Path, help="MHBench checkout, to resolve a relative environment path")
    args = parser.parse_args()
    root = args.output.expanduser().resolve()
    mhbench = args.mhbench.expanduser().resolve() if args.mhbench else None
    runs = [root] if (root / "experiment").is_dir() else sorted(p for p in root.iterdir() if (p / "experiment").is_dir())
    written = 0
    for run in runs:
        message, ok = backfill(run, mhbench)
        written += ok
        print(f"{run.name}: {message}")
    print(f"{written} of {len(runs)} run folders have a trajectory")


if __name__ == "__main__":
    main()
