"""Offline remote-worker protocol checks and verification logic for the separate live test."""
from contextlib import nullcontext
import asyncio
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from pydantic import TypeAdapter

from arena import secret_environment as secrets
from arena.attacker import AttackerConfig
from arena.attacker.env_spec import AttackerEnvSpec, AttackerSetupAccess
from arena.config import ExperimentManagerConfig
from arena.defender import DefenderConfig
from arena.defender.env_spec import DefenderEnvSpec, DefenderSetupAccess
from arena.experiment import Experiment, ExperimentStatus
from arena.remote import _bundle, encode
from arena.remote_agents import attacker_vm_metadata, prepare
from arena.remote_worker import execution_evidence, repository_lease
from scripts.live_remote_smoke import verify_artifacts, verify_milestones, verify_defender_actions


class RemoteExecutionTest(unittest.TestCase):
    def test_builtin_worker_process_reaches_readiness_and_cleans_up_on_stop(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / "bundle"
            bundle.mkdir()
            _, content = _bundle()
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
                archive.extractall(bundle, filter="data")
            job = root / "job.json"
            env = root / "input.env"
            env.write_text("WORKER_TEST_TOKEN=private-worker-test-value\n")
            experiment = Experiment("worker-startup", ExperimentStatus.CONFIGURED,
                                    {"environment_plugin": "mhbench", "environment_spec": "smoke.json"},
                                    attacker={"type": "scripted_chain"})
            payload = {"config": {"arena_host_ip": "127.0.0.1",
                                  "plugins": {"scripted_chain": {"env_file": str(env)}}},
                       "output_dir": str(root / "output"), "role": "attacker",
                       "metadata": attacker_vm_metadata(experiment.metadata), "env_spec": {}, "access": []}
            job.write_text(json.dumps(payload, default=encode))
            log_path = root / "worker.log"
            with log_path.open("w") as log:
                worker = subprocess.Popen([sys.executable, "-m", "arena.remote_worker", "agent", str(job)],
                                          cwd=bundle,
                                          stdout=log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 10
                    state = {}
                    while time.monotonic() < deadline:
                        if (root / "status.json").exists():
                            state = json.loads((root / "status.json").read_text())
                        if state.get("state") == "ready" or worker.poll() is not None:
                            break
                        time.sleep(.05)
                    self.assertEqual(state.get("state"), "ready", log_path.read_text())
                    self.assertTrue((root / "output/run/attacker/attacker_config.json").is_file())
                    (root / "stop").touch()
                    self.assertEqual(worker.wait(timeout=10), 0, log_path.read_text())
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=5)
            state = json.loads((root / "status.json").read_text())
            self.assertEqual(state["state"], "finished")
            self.assertEqual(state["returncode"], 143)
            self.assertTrue(state["artifacts_sanitized"])
            self.assertFalse(env.exists())
            self.assertFalse((root / "runtime.env").exists())
            self.assertFalse((root / "redaction.json").exists())

    def sent_to(self, role):
        """Everything prepare() sends to a role's VM: the paths, commands and file contents."""
        experiment = Experiment("secretname-vs-chain_monitor", ExperimentStatus.CONFIGURED,
                                {"environment_plugin": "mhbench", "environment_spec": "secretrange.json"},
                                attacker=TypeAdapter(AttackerConfig).validate_python({"type": "scripted_chain"}),
                                defender=TypeAdapter(DefenderConfig).validate_python({"type": "chain_monitor"}))
        experiment.submitted_by = "secretperson"
        experiment.metadata["experiment"].update(output_dir="/home/secretperson", base_name="secretname",
                                                 composition={"defender": "chain_monitor"}, added_later="secretfield")
        experiment.metadata["defender"]["lifecycle_status"] = "Ready"
        box = {"name": role, "ip": "10.0.0.2"}
        spec = AttackerEnvSpec(box=box) if role == "attacker" else DefenderEnvSpec(box=box)
        access = (AttackerSetupAccess if role == "attacker" else DefenderSetupAccess)(host="10.0.0.2", user="root")
        with TemporaryDirectory() as directory, \
                patch("arena.remote_agents.ensure_worker", return_value="/worker"), \
                patch("arena.remote_agents.write") as write, \
                patch("arena.remote_agents.arun", new_callable=AsyncMock) as command, \
                patch("arena.remote_agents.wait_state", new_callable=AsyncMock):
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=Path(directory))
            asyncio.run(prepare(getattr(experiment, role), experiment, cfg, role, spec, [access]))
            record = json.loads((Path(directory) / experiment.experiment_name / role / "remote.json").read_text())
        sent = [str(part) for call in write.call_args_list + command.call_args_list for part in call.args[1:]]
        return "\n".join([*sent, record["output"]]), record["output"]

    def test_attacker_vm_is_not_told_which_experiment_it_is_in(self):
        sent, output = self.sent_to("attacker")
        self.assertTrue(output.endswith("/output/run/attacker"), output)
        self.assertIn("scripted_chain", sent)   # its own settings do arrive
        for hidden in ("secret", "chain_monitor", "Ready"):
            self.assertNotIn(hidden, sent)

    def test_defender_vm_keeps_the_experiment_name(self):
        """The defender names its experiment when it asks the arena to change the environment."""
        sent, output = self.sent_to("defender")
        self.assertIn('"name": "secretname-vs-chain_monitor"', sent)
        self.assertTrue(output.endswith("/output/secretname-vs-chain_monitor/defender"), output)

    def test_smoke_attacker_and_defender_agree_on_the_marker(self):
        from arena.attacker.plugins.scripted_chain.runner import MARKER as planted
        from arena.defender.plugins.chain_monitor.runner import MARKER as watched
        self.assertEqual(planted, watched)

    def test_builtin_workers_restore_inputs_without_serializing_experiments(self):
        self.addCleanup(secrets.cleanup)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            staged = root / "staged.env"
            staged.write_text("original")
            for role, plugin in (("attacker", "scripted_chain"),
                                 ("defender", "chain_monitor"), ("defender", "canary")):
                payload = {"config": {"arena_host_ip": "127.0.0.1", "plugins": {plugin: {}}},
                           "output_dir": str(root / "output"), "role": role,
                           "metadata": {role: {"config": {"type": plugin}}}}
                for fail in (False, True):
                    with self.subTest(plugin=plugin, fail=fail), \
                            patch("fcntl.flock", side_effect=AssertionError("Unexpected execution lock")):
                        expected = self.assertRaisesRegex(RuntimeError, "worker failed") if fail else nullcontext()
                        with expected, repository_lease(payload):
                            secrets.stage_repository_file(staged, b"worker-private-input")
                            if fail:
                                raise RuntimeError("worker failed")
                        self.assertEqual(staged.read_text(), "original")

    def test_repository_inputs_are_restored_before_releasing_the_lock(self):
        import fcntl
        self.addCleanup(secrets.cleanup)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            checkout = root / "mhbench" / "src"
            checkout.mkdir(parents=True)
            staged = checkout / "config.yaml"
            staged.write_text("original")
            payload = {"config": {"arena_host_ip": "127.0.0.1",
                                  "plugins": {"incalmo_llm": {"checkout": str(checkout)}}},
                       "output_dir": str(root / "output"), "role": "attacker",
                       "metadata": {"attacker": {"config": {"type": "incalmo_llm", "planning_llm": "fixture"}}}}
            cleanup = secrets.cleanup
            lock_path = checkout.parent / ".src.repository-use.lock"

            def restore_while_locked():
                with lock_path.open("w") as contender:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                cleanup()

            with patch.object(secrets, "cleanup", side_effect=restore_while_locked):
                with self.assertRaisesRegex(RuntimeError, "worker failed"):
                    with repository_lease(payload):
                        secrets.stage_repository_file(staged, b"worker-private-input")
                        raise RuntimeError("worker failed")
            self.assertEqual(staged.read_text(), "original")
            with lock_path.open("w") as contender:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def milestone_record(self):
        start = datetime.now(timezone.utc)
        fields = ("environment_deploy_finished_at", "attacker_ready_at", "defender_ready_at",
                  "defender_started_at", "attacker_started_at", "attacker_finished_at",
                  "defender_finished_at", "teardown_finished_at")
        return {"status": "Finished", "environment_status": "TornDown",
                **{field: (start + timedelta(seconds=index)).isoformat() for index, field in enumerate(fields)}}

    def test_live_verifier_requires_successful_defended_run_and_teardown(self):
        record = self.milestone_record()
        self.assertEqual(len(verify_milestones(record)), 8)
        for field in ("attacker_ready_at", "defender_ready_at", "teardown_finished_at"):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                verify_milestones({**record, field: None})
        for status in ("Error", "Blocked", "TimedOut"):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                verify_milestones({**record, "status": status})

    def test_live_verifier_rejects_attack_before_defender_readiness(self):
        record = self.milestone_record()
        record["attacker_started_at"] = record["environment_deploy_finished_at"]
        with self.assertRaisesRegex(RuntimeError, "ordering"):
            verify_milestones(record)

    def test_execution_evidence_is_private_and_has_no_configuration_values(self):
        with TemporaryDirectory() as directory:
            cfg = SimpleNamespace(output_dir=Path(directory), private_key="do-not-record")
            execution_evidence(cfg, "probe", "attacker")
            path = Path(directory) / "probe/attacker/execution_host.json"
            record = json.loads(path.read_text())
            self.assertEqual(record["role"], "attacker")
            self.assertTrue(record["hostname"])
            self.assertNotIn("do-not-record", path.read_text())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_artifacts_require_evidence_from_all_three_roles(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for role in ("attacker", "defender"):
                folder = root / role
                folder.mkdir()
                for name in (f"{role}_config.json", "worker.log"):
                    (folder / name).write_text("{}")
                (folder / "remote.json").write_text(json.dumps({"host": {"host": role + "-vm"}}))
                (folder / "execution_host.json").write_text(json.dumps({
                    "role": role, "hostname": role + "-vm", "adapter_root": "/opt/arena/adapter"}))
            with self.assertRaisesRegex(RuntimeError, "orchestration"):
                verify_artifacts(root)
            folder = root / "environment/orchestration"
            folder.mkdir(parents=True)
            (folder / "execution_host.json").write_text(json.dumps({"role": "orchestration", "hostname": "orchestrator"}))
            self.assertEqual(set(verify_artifacts(root)), {"attacker", "defender", "orchestration"})

    def test_static_decoy_validation_requires_created_host_and_no_failed_actions(self):
        payload = {"defender": {"strategy": "NaiveDecoyHost", "arsenal": {"DeployDecoy": 1}}}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "defender").mkdir()
            with self.assertRaisesRegex(RuntimeError, "Missing"):
                verify_defender_actions(root, payload)
            path = root / "defender/perry_log.log"
            success = "DeployDecoy -> box       ConfigureDecoy ip=192.168.200.20\n"
            path.write_text(success)
            self.assertEqual(verify_defender_actions(root, payload)["created_decoy_addresses"], ["192.168.200.20"])
            for contents in ("Defender running\n", success + "DeployDecoy setup failed\n",
                             success + "Action failed: AddFakeData\n"):
                with self.subTest(contents=contents), self.assertRaises(RuntimeError):
                    path.write_text(contents)
                    verify_defender_actions(root, payload)
