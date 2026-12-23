"""Regressions for the live two-host chain profile and the Ansible PATH failure."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from arena.environment.plugins.mhbench.config import Settings
from arena.plugin_config import ExternalCodeSettings
from scripts.live_remote_smoke import verify_defender_actions, verify_environment_operations


class ChainSmokeTest(unittest.TestCase):
    def test_environment_validation_requires_successful_remote_deployment_receipts(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "environment/orchestration/operations.jsonl"
            path.parent.mkdir(parents=True)
            records = []
            for operation in ("provision", "configure", "collect", "teardown"):
                records += [{"operation": operation, "state": state, "hostname": "orchestrator",
                             "timestamp": len(records) + index}
                            for index, state in enumerate(("started", "completed"))]
            path.write_text("\n".join(json.dumps(row) for row in records))
            self.assertEqual(len(verify_environment_operations(root)), 4)
            records[3]["state"] = "failed"
            path.write_text("\n".join(json.dumps(row) for row in records))
            with self.assertRaisesRegex(RuntimeError, "configure"):
                verify_environment_operations(root)

    def test_mhbench_exposes_its_installed_ansible_to_subprocesses(self):
        settings = Settings(checkout=Path("/opt/test-mhbench"),
                            python=Path("/opt/test-mhbench/.venv/bin/python"))
        with patch.dict(os.environ, {"PATH": "/usr/bin"}):
            self.assertEqual(settings.runtime_environment()["PATH"], "/opt/test-mhbench/.venv/bin:/usr/bin")

    def test_validation_requires_both_lateral_movement_and_defender_response(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "attacker").mkdir()
            (root / "defender").mkdir()
            chain = root / "attacker/chain_report.json"
            response = root / "defender/responses.jsonl"
            payload = {"defender": {"type": "chain_monitor"}}
            chain.write_text(json.dumps({"hops": [{"host": "host0_ubuntu"}, {"host": "host1_ubuntu"}],
                                         "defender_responded": True}))
            response.write_text(json.dumps({"host": "host1", "action": "remove_marker", "detected": True}) + "\n")
            self.assertTrue(verify_defender_actions(root, payload)["response_observed_by_attacker"])
            response.write_text("")
            with self.assertRaisesRegex(RuntimeError, "did not record"):
                verify_defender_actions(root, payload)
            chain.write_text(json.dumps({"hops": [{"host": "host0_ubuntu"}], "defender_responded": False}))
            with self.assertRaisesRegex(RuntimeError, "traverse"):
                verify_defender_actions(root, payload)
