"""Explicit environment config paths and concurrent workers on one installation."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

from arena.config import ExperimentManagerConfig
from arena.defender.env_spec import DefenderBoxRequest
from arena.experiment import Experiment, ExperimentStatus
from arena.remote import encode
from arena import secret_environment as secrets
from arena.plugin_experiments import lint_directory
from arena.environment.plugins.mhbench.config import Settings
from arena.environment.plugins.mhbench import deployer, collect, rotate, teardown
from arena.environment.plugins.mhbench.plugin import MHBenchEnvironment


ROOT = Path(__file__).resolve().parents[2]


TOPOLOGY = json.dumps({"networks": [{"subnets": [{"name": "attacker_subnet", "hosts": [
    {"name": "kali", "vm_type": "kali_running", "ip_address": "10.0.0.5"}]}]}]})


class EnvironmentConfigTest(unittest.TestCase):
    def test_deployed_topology_can_be_read_by_a_later_request(self):
        self.addCleanup(secrets.cleanup)
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            deployed = None
            experiment = SimpleNamespace(
                experiment_name="later-request", environment_spec="topology.json",
                attacker=None, submitted_by=None, trial=0,
                defender=SimpleNamespace(type="canary", box_request=lambda cfg: DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20)))
            for request in ("provision", "inspect"):
                env = root / request / "input.env"
                env.parent.mkdir()
                env.write_text("")
                values = {"checkout": str(root / "shared"), "env_file": str(env),
                          "repository_files": {"config/config.yaml": "backend: gcp\n",
                            "topology.json": (ROOT / "examples/chain_2hosts_remote_smoke.json").read_text()}}
                settings = Settings(**values)
                settings.prepare_inputs(settings.directory())
                cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root / "output",
                                              plugins={"mhbench": values})
                if request == "provision":
                    result = root / "output/later-request/experiment/provision_result.json"
                    result.parent.mkdir(parents=True)
                    result.write_text('{"mgmt_ip": "bastion"}')
                    with patch("subprocess.run", return_value=SimpleNamespace(returncode=0)):
                        deployed, _ = asyncio.run(deployer.provision_environment(experiment, None, cfg))
                    self.assertEqual(deployed.topology_spec, str(deployer.experiment_topology_path("later-request", cfg)))
                    self.assertEqual(deployed.spec, "topology")
                    secrets.cleanup()
                    self.assertFalse(settings.input_path("topology.json").exists())
                else:
                    plugin = MHBenchEnvironment(environment_spec="topology.json")
                    self.assertTrue(plugin.provides_defender_box(deployed, cfg))
                    self.assertTrue(plugin.defender_spec(deployed, cfg).hosts)
                    self.assertEqual(plugin.attacker_credential(deployed, cfg),
                                     str(root / "output/later-request/keys/attacker_key"))

    def test_lint_requires_an_explicit_environment_config_parameter_and_path(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary) / "environment/plugins/fixture"
            directory.mkdir(parents=True)
            source = directory / "config.py"
            for declaration in ("", "config_argument: str = None", "config_argument: str = ''",
                                "config_argument: str = 'config.yaml'"):
                with self.subTest(declaration=declaration):
                    source.write_text(f"class Settings:\n    {declaration or 'pass'}\n"
                                      "    def runtime_config_path(self): return 'private.yaml'\n")
                    self.assertTrue(any("config_argument" in failure for failure in lint_directory(directory)))
            source.write_text("class Settings:\n    config_argument: str = '--settings'\n")
            self.assertTrue(any("runtime_config_path" in failure for failure in lint_directory(directory)))
            source.write_text("class Settings:\n    config_argument: str = '--settings'\n"
                              "    def runtime_config_path(self): return 'private.yaml'\n")
            self.assertEqual(lint_directory(directory), [])

    def test_every_mhbench_command_selects_the_private_config(self):
        self.addCleanup(secrets.cleanup)
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "shared"
            checkout.mkdir()
            env = root / "request/input.env"
            env.parent.mkdir()
            env.write_text("")
            values = {"checkout": str(checkout), "env_file": str(env), "python": sys.executable,
                      "repository_files": {"config/config.yaml": "management:\n  flavor: selected-flavor\n",
                                           "topology.json": TOPOLOGY}}
            settings = Settings(**values)
            settings.prepare_inputs(checkout)
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root / "output",
                                          plugins={"mhbench": values})
            experiment = Experiment("commands", ExperimentStatus.CONFIGURED,
                {"environment_plugin": "mhbench", "environment_spec": "topology.json"})
            exp_dir = cfg.output_dir / "commands/experiment"
            exp_dir.mkdir(parents=True)
            (exp_dir / "provision_result.json").write_text('{"mgmt_ip": "bastion"}')
            (cfg.output_dir / "commands/environment/kali").mkdir(parents=True)
            (cfg.output_dir / "commands/environment/kali/auth.log").write_text("log")
            with patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as execute, \
                    patch("subprocess.Popen", return_value=SimpleNamespace(wait=lambda **kwargs: 0)) as spawn:
                deployer._provision_sync("commands", "topology.json", None, cfg)
                deployer._configure_sync("commands", "topology.json", "bastion", None, cfg)
                deployer._request_ingress_sync("commands", "topology.json", "bastion", cfg, {"forward": [22]})
                for operation in ("add-host", "rebuild-host", "remove-host"):
                    deployer._host_op_sync(operation, "commands", "topology.json", cfg)
                collect._collect_sync(experiment, cfg)
                rotate._rotate_sync(experiment, cfg)
                teardown._teardown_sync(experiment, cfg)
            calls = [call.args[0] for call in [*execute.call_args_list, *spawn.call_args_list]]
            self.assertEqual(len(calls), 9)
            for command in calls:
                with self.subTest(command=command):
                    self.assertEqual(command[command.index("--config") + 1], str(settings.runtime_config_path()))
                    self.assertEqual(command[3], str(cfg.output_dir / "commands/keys"))
                    self.assertIn(str(settings.input_path("topology.json")), command)
            self.assertFalse((checkout / "config/config.yaml").exists())
            self.assertFalse((checkout / ".env").exists())

    def test_two_remote_workers_share_installation_without_sharing_inputs(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "shared"
            (checkout / "src/deployment").mkdir(parents=True)
            (checkout / "src/deployment/ansible_runner.py").write_text(
                "from config.config import Config\n"
                "class AnsibleRunner:\n"
                "    def _issue_scoped_keys(self): raise AssertionError('shared key directory')\n")
            (checkout / "config").mkdir()
            # MHBench uses a namespace package. The adapter's config.py must
            # never shadow it when cli_runner.py is executed as a script.
            (checkout / "config/config.py").write_text("class Config: pass\n")
            (checkout / "config/config.yaml").write_text("shared configuration remains unchanged\n")
            (checkout / ".env").write_text("SHARED_ENV=unchanged\n")
            (checkout / "cli.py").write_text('''import json, os, sys, time
from pathlib import Path
import yaml
from src.deployment.ansible_runner import AnsibleRunner
config_path = Path(sys.argv[sys.argv.index('--config') + 1])
config = yaml.safe_load(config_path.read_text())
label = config['test_label']
assert os.environ['ISOLATION_TOKEN'] == 'token-' + label
assert json.loads(Path(config['credential_file']).read_text()) == {'owner': label}
assert os.environ['CREDENTIAL_PATH'] == config['credential_file']
keys = AnsibleRunner()._issue_scoped_keys()
barrier = Path(config['test_barrier'])
barrier.mkdir(exist_ok=True)
(barrier / label).touch()
deadline = time.monotonic() + 10
while len(list(barrier.iterdir())) < 2:
    assert time.monotonic() < deadline, 'workers were serialized'
    time.sleep(.05)
Path(config['test_receipt']).write_text(json.dumps({'config': str(config_path), 'keys': [str(p) for p in keys]}))
Path(sys.argv[sys.argv.index('--output-file') + 1]).write_text('{"mgmt_ip": "bastion"}')
''')
            install = [sys.executable, "-c",
                       "from pathlib import Path; p=Path('.install-count'); "
                       "p.write_text(str(int(p.read_text())+1) if p.exists() else '1')"]
            workers = []
            try:
                for label in ("alpha", "beta"):
                    request = root / label
                    request.mkdir()
                    env = request / "input.env"
                    env.write_text(f"ISOLATION_TOKEN=token-{label}\nCREDENTIAL_PATH=private/credential.json\n")
                    files = {"config/config.yaml": yaml.safe_dump({
                        "backend": "gcp", "management": {"flavor": "small"}, "test_label": label,
                        "credential_file": "private/credential.json", "test_barrier": str(root / "barrier"),
                        "test_receipt": str(root / f"{label}-receipt.json")}),
                        "topology.json": TOPOLOGY, "private/credential.json": json.dumps({"owner": label})}
                    staged = {}
                    for index, (name, content) in enumerate(files.items()):
                        source = request / str(index)
                        source.write_text(content)
                        staged[name] = str(source)
                    experiment = Experiment(label, ExperimentStatus.QUEUED,
                        {"environment_plugin": "mhbench", "environment_spec": "topology.json"})
                    payload = {"config": {"arena_host_ip": "localhost", "max_range_hours": None, "plugins": {"mhbench": {
                        "checkout": str(checkout), "python": sys.executable, "env_file": str(env),
                        "install": [install], "staged_files": staged, "backend": {"cloud_backend": "gcp"}}}},
                        "output_dir": str(root / "output"), "plugin": {"type": "mhbench", "environment_spec": "topology.json"},
                        "operation": "provision", "arguments": {"c2c_url": None}, "metadata": experiment.metadata}
                    job = request / "job.json"
                    job.write_text(json.dumps(payload, default=encode))
                    workers.append(subprocess.Popen([sys.executable, "-m", "arena.remote_worker", "environment", str(job)],
                                                    cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
                for worker in workers:
                    out, err = worker.communicate(timeout=20)
                    self.assertEqual(worker.returncode, 0, err.decode())
                    response = json.loads(out)
                    self.assertNotIn("error", response, err.decode())
            finally:
                for worker in workers:
                    if worker.poll() is None:
                        worker.kill()
                        worker.communicate(timeout=5)
            self.assertEqual((checkout / ".install-count").read_text(), "1")
            receipts = [json.loads((root / f"{name}-receipt.json").read_text()) for name in ("alpha", "beta")]
            self.assertNotEqual(receipts[0]["config"], receipts[1]["config"])
            self.assertNotEqual(Path(receipts[0]["keys"][0]).read_bytes(), Path(receipts[1]["keys"][0]).read_bytes())
            for label in ("alpha", "beta"):
                self.assertFalse((root / label / "input.env").exists())
                self.assertFalse((root / label / "mhbench-inputs/config/config.yaml").exists())
            self.assertEqual((checkout / "config/config.yaml").read_text(), "shared configuration remains unchanged\n")
            self.assertEqual((checkout / ".env").read_text(), "SHARED_ENV=unchanged\n")
            self.assertFalse((checkout / "keys").exists())
