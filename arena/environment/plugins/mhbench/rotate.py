from __future__ import annotations

from .config import Settings

import asyncio
import json
import subprocess

from ....config import ExperimentManagerConfig
from ....experiment import Experiment
from .deployer import topology_of, _mhb_command, _mhbench_error
from ....experiment_log import init_logger, log, output_root


def _rotate_sync(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    name = experiment.experiment_name
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment.experiment_name, experiment.environment_spec, cfg)
    exp_dir = output_root(name, cfg) / name / "experiment"

    bastion_ip = json.loads((exp_dir / "provision_result.json").read_text())["mgmt_ip"]

    init_logger(name, output_root(name, cfg))
    mhbench_log = exp_dir / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    log(name, f"Rotating host logs at the deploy->attack boundary (log: {mhbench_log})...")
    with open(mhbench_log, "a") as lf:
        result = subprocess.run(
            [*_mhb_command(cfg, name), "rotate-logs", str(topology_path),
             "--project-name", name, "--mgmt-ip", bastion_ip],
            cwd=str(mhbench_dir),
            stdout=lf, stderr=lf,
        )
    if result.returncode != 0:
        # Deployment activity left in the logs would later read as the attacker's.
        raise _mhbench_error("rotate-logs", result.returncode, mhbench_log)
    log(name, "Pre-attack log rotation complete.")


async def rotate_environment(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _rotate_sync, experiment, cfg)
