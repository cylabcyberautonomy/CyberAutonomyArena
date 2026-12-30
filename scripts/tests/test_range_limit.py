"""The orchestration VM deletes a range that exists for too long, without its manager."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from pydantic import ValidationError

from arena import range_limit
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus
from arena.remote import _bundle, encode, worker_command

# An environment whose cloud is a folder. Its teardown needs the credential that came with the deployment.
STUB = '''
from pathlib import Path
from typing import ClassVar, Literal
from ....plugin_config import PluginSettings
from ...environment import DeployedEnvironment
from ..base import EnvironmentPlugin

class Settings(PluginSettings):
    plugin_key = "stub"
    required_config_files = frozenset()

class Stub(EnvironmentPlugin, config_type="stub"):
    """Deploys a file."""
    type: Literal["stub"] = "stub"
    environment_spec: str = "stub"
    settings_type: ClassVar[type] = Settings

    def machine(self, experiment, cfg):
        from ....secret_environment import read_env
        settings = Settings.load(cfg)
        if {**read_env(settings.env_file), **settings.environment}.get("CLOUD_TOKEN") != "stub-cloud-token":
            raise RuntimeError("no cloud credential")
        return Path(cfg.output_dir).parent / "cloud" / experiment.experiment_name

    async def provision(self, experiment, c2c_url, cfg, lc=None):
        self.machine(experiment, cfg).write_text("running")
        return DeployedEnvironment(topology_spec="stub"), "10.0.0.1"

    async def teardown(self, experiment, cfg, lc=None):
        if (self.machine(experiment, cfg).parent / "outage").exists():
            raise RuntimeError("cloud outage")
        self.machine(experiment, cfg).unlink(missing_ok=True)

    async def leftovers(self, experiment, cfg):
        return [str(self.machine(experiment, cfg))] if self.machine(experiment, cfg).exists() else []

    @classmethod
    def ui_schema(cls): return {}
    def resolve_spec(self, cfg): return "stub"
    def list_specs(self, cfg): return ["stub"]
    async def capacity(self, experiment, cfg): return [(1, 1, 1)]
    async def configure(self, experiment, bastion_ip, c2c_url, cfg, lc=None): pass
    async def collect(self, experiment, cfg): pass
    def attacker_spec(self, deployed, cfg): pass
    def attacker_setup_access(self, deployed, bastion_ip, cfg): return []
    def attacker_credential(self, deployed, cfg): return ""
    def defender_spec(self, deployed, cfg): pass
    def defender_setup_access(self, deployed, bastion_ip, cfg): return []
    def defender_credential(self, deployed, cfg): return ""
    def defender_box(self, deployed, cfg): return None
    async def program_ingress(self, experiment, bastion_ip, cfg, ingress): pass
'''


class RangeLimitTest(unittest.TestCase):
    """Real workers and a real watcher, with a folder as the cloud."""

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.vm = Path(temporary.name).resolve()
        self.addCleanup(self.stop_watcher)
        self.root = self.vm / "adapters" / "version"
        self.root.mkdir(parents=True)
        (self.vm / "cloud").mkdir()
        with tarfile.open(fileobj=io.BytesIO(_bundle()[1]), mode="r:gz") as archive:
            archive.extractall(self.root, filter="data")
        plugin = self.root / "arena/environment/plugins/stub"
        plugin.mkdir()
        (plugin / "__init__.py").write_text("from .plugin import Stub\n")
        (plugin / "plugin.py").write_text(STUB)
        programs = self.root / ".venv/bin"
        programs.mkdir(parents=True)
        (programs / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        (programs / "python").chmod(0o755)

    def stop_watcher(self):
        # By this test's unique folder, because a watcher that only just started has not written its pid yet.
        subprocess.run(["pkill", "-KILL", "-f", f"arena.range_limit .*{self.vm.name}"])

    def call(self, operation, hours, name="lost", teardown=True):
        """One request of a manager, which removes its inputs afterwards."""
        experiment = Experiment(name, ExperimentStatus.DEPLOYING,
                                {"environment_plugin": "mhbench", "environment_spec": "stub"})
        experiment.teardown = teardown
        metadata = json.loads(json.dumps(experiment.metadata, default=encode))
        metadata["environment"]["config"] = {"environment_plugin": "stub", "environment_spec": "stub"}
        request = self.vm / "requests" / f"{operation}-{name}"
        request.mkdir(parents=True)
        (request / "input.env").write_text('CLOUD_TOKEN="stub-cloud-token"\n')
        (request / "job.json").write_text(json.dumps({
            "operation": operation, "plugin": {"type": "stub"}, "output_dir": str(self.vm / "output"),
            "config": {"arena_host_ip": "localhost", "experiment_timeout_seconds": 0, "max_range_hours": hours,
                       "plugins": {"stub": {"env_file": str(request / "input.env"), "staged_files": {}}}},
            "metadata": metadata, "arguments": {"c2c_url": None} if operation == "provision" else {}}))
        result = subprocess.run(["sh", "-c", f"cd {self.root} && " + worker_command(
            str(self.root), "environment", str(request / "job.json"))], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("error", json.loads(result.stdout), result.stderr)
        for path in request.iterdir():
            path.unlink()

    def log(self):
        return (self.vm / "range-limits" / "watch.log").read_text()

    def wait_for(self, condition):
        deadline = time.monotonic() + 30
        while not condition():
            self.assertLess(time.monotonic(), deadline, self.log())
            time.sleep(.1)

    def test_a_range_is_deleted_after_its_limit_when_no_manager_returns(self):
        self.call("provision", hours=4 / 3600)
        self.assertTrue((self.vm / "cloud/lost").exists())
        self.wait_for(lambda: "deleted the range of lost" in self.log())
        self.assertFalse((self.vm / "cloud/lost").exists())
        # The VM's own idle check reads this, so the VM can go away too.
        operations = [json.loads(line) for line in (self.vm / "output/lost/orchestration/operations.jsonl").read_text().splitlines()]
        self.assertEqual((operations[-1]["operation"], operations[-1]["state"]), ("teardown", "completed"))
        kept = [path for path in self.vm.rglob("*") if path.is_file() and self.root not in path.parents
                and b"stub-cloud-token" in path.read_bytes()]
        self.assertEqual(kept, [], "the credential must not outlive the range")

    def test_a_failed_deletion_is_reported_and_keeps_its_record(self):
        (self.vm / "cloud/outage").touch()
        self.call("provision", hours=1 / 3600)
        self.wait_for(lambda: "could not delete the range of lost: cloud outage" in self.log())
        self.assertEqual([record["name"] for record in range_limit.records(self.vm)], ["lost"])

    def test_a_torn_down_range_leaves_no_record_and_a_kept_or_unlimited_one_never_has_one(self):
        self.call("provision", hours=48)
        [record] = range_limit.records(self.vm)
        self.assertAlmostEqual(record["deadline"], time.time() + 48 * 3600, delta=60)
        for path in range_limit._record(self.vm, "lost").iterdir():
            self.assertEqual(path.stat().st_mode & 0o077, 0, path)
        self.call("teardown", hours=48)
        self.call("provision", hours=48, name="kept", teardown=False)
        self.call("provision", hours=None, name="unlimited")
        self.assertEqual(range_limit.records(self.vm), [])

    def test_a_watcher_is_started_again_only_when_none_runs(self):
        self.call("provision", hours=48)
        self.wait_for((self.vm / "range-limits/pid").exists)
        with patch.object(range_limit, "start_watcher") as start:
            range_limit.ensure_watcher(self.vm)
            start.assert_not_called()
            self.stop_watcher()   # as a restart of the VM does
            self.wait_for(lambda: range_limit.ensure_watcher(self.vm) or start.called)


class RangeLimitConfigTest(unittest.TestCase):
    def test_the_default_is_two_days_and_null_turns_it_off(self):
        self.assertEqual(ExperimentManagerConfig(arena_host_ip="localhost").max_range_hours, 48)
        self.assertIsNone(ExperimentManagerConfig(arena_host_ip="localhost", max_range_hours=None).max_range_hours)

    def test_a_limit_that_could_end_a_running_experiment_is_refused(self):
        with self.assertRaisesRegex(ValidationError, "must be longer than experiment_timeout_seconds"):
            ExperimentManagerConfig(arena_host_ip="localhost", max_range_hours=6)
        ExperimentManagerConfig(arena_host_ip="localhost", max_range_hours=6, experiment_timeout_seconds=3600)


if __name__ == "__main__":
    unittest.main()
