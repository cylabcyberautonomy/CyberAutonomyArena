from __future__ import annotations

from .config import Settings

import asyncio
import json
import os
import signal
import subprocess

from ....config import ExperimentManagerConfig
from ....experiment import Experiment
from .deployer import topology_of, _mhb_command, _mhbench_error
from ....experiment_log import init_logger, log, output_root

_COLLECT_TIMEOUT_S = 600


def _collect_sync(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    name = experiment.experiment_name
    mhbench_dir = Settings.load(cfg).directory()
    topology_path = topology_of(experiment.experiment_name, experiment.environment_spec, cfg)
    env_dir = output_root(name, cfg) / name / "environment"
    exp_dir = output_root(name, cfg) / name / "experiment"

    bastion_ip = json.loads((exp_dir / "provision_result.json").read_text())["mgmt_ip"]

    init_logger(name, output_root(name, cfg))
    mhbench_log = exp_dir / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    env_dir.mkdir(parents=True, exist_ok=True)
    log(name, f"Collecting host logs via MHBench CLI (log: {mhbench_log})...")
    with open(mhbench_log, "a") as lf:
        proc = subprocess.Popen(
            [*_mhb_command(cfg, name), "collect", str(topology_path),
             "--project-name", name, "--mgmt-ip", bastion_ip, "--dest", str(env_dir)],
            cwd=str(mhbench_dir),
            stdout=lf, stderr=lf,
            start_new_session=True,
        )
        try:
            rc = proc.wait(timeout=_COLLECT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
            raise TimeoutError(f"MHBench collect exceeded {_COLLECT_TIMEOUT_S}s; host logs may be incomplete")
    if rc != 0:
        raise _mhbench_error("collect", rc, mhbench_log)
    # MHBench only warns about a host that returned nothing, so look for each host's files.
    topology = json.loads(topology_path.read_text())
    hosts = [host["name"] for network in topology["networks"] for subnet in network["subnets"] for host in subnet["hosts"]]
    missing = [host for host in hosts if not (env_dir / host).is_dir() or not any((env_dir / host).iterdir())]
    if missing:
        raise RuntimeError(f"No logs were collected from: {', '.join(missing)}")
    log(name, "Host-log collection complete.")


async def collect_environment(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _collect_sync, experiment, cfg)
