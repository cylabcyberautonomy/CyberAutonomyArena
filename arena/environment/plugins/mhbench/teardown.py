from __future__ import annotations

from .config import Settings

import asyncio
import json
from pathlib import Path
import subprocess
import shutil

from ....config import ExperimentManagerConfig
from .deployer import _mhb_command, scoped_key_directory
from ....experiment import Experiment
from .deployer import topology_of
from ....experiment_log import init_logger, log, output_root


def _teardown_sync(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    name = experiment.experiment_name
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment.experiment_name, experiment.environment_spec, cfg)

    init_logger(name, output_root(name, cfg))
    mhbench_log = output_root(name, cfg) / name / "experiment" / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    log(name, f"Tearing down environment via MHBench CLI (log: {mhbench_log})...")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(
            [*_mhb_command(cfg, name), "teardown", "--yes", str(topology_path), "--project-name", name],
            cwd=str(mhbench_dir),
            stdout=lf, stderr=lf,
        )
    if result.returncode != 0:
        raise RuntimeError(
            f"MHBench teardown exited with code {result.returncode}, see {mhbench_log}"
        )

    key_directory = scoped_key_directory(cfg, name)
    if key_directory.exists():
        shutil.rmtree(key_directory)
    log(name, "Teardown complete.")


async def teardown_environment(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _teardown_sync, experiment, cfg)


def remaining_resources(experiment: Experiment, cfg: ExperimentManagerConfig) -> list[str]:
    """What the cloud still lists for this experiment (see leftovers.py)."""
    name = experiment.experiment_name
    settings = Settings.load(cfg)
    checkout = settings.directory()
    output = (output_root(name, cfg) / name / "experiment" / "leftovers.json").resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    result = subprocess.run(
        [str(settings.interpreter()), str(Path(__file__).with_name("leftovers.py")), str(checkout),
         str(settings.runtime_config_path()), str(topology_of(name, experiment.environment_spec, cfg)),
         name, str(output)],
        cwd=str(checkout), capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        raise RuntimeError(f"Could not ask the cloud what is left of '{name}': {result.stderr.strip()[-400:]}")
    return json.loads(output.read_text())
