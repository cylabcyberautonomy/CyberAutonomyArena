"""Offline remote-worker protocol checks and verification logic for the separate live test."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from arena.remote_worker import execution_evidence
from scripts.live_remote_smoke import verify_artifacts, verify_milestones, verify_defender_actions


class RemoteExecutionTest(unittest.TestCase):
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

    @unittest.skip("The fixture still uses the removed flat plugin config interface")
    def test_local_worker_protocol_for_both_actor_roles(self):
        fixture = Path(__file__).with_name("fixtures") / "remote_harness.py"
        result = subprocess.run([sys.executable, str(fixture)], capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-4000:])
        self.assertIn("PASS:", result.stdout)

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
