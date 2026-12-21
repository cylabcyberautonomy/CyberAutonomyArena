"""Check the trajectory the two Incalmo attackers build from a small fixture run folder."""

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from arena import trajectory
from arena.attacker.plugins.incalmo_llm import IncalmoLLMAttacker
from arena.attacker.plugins.incalmo_strategy import IncalmoStrategyAttacker

FIXTURE = Path(__file__).parent / "fixtures" / "incalmo_run"


class IncalmoLLMTrajectoryTest(unittest.TestCase):
    plugin = IncalmoLLMAttacker

    def build(self, spec=None, deployed=None, drop=()):
        """Copy the fixture run, point it at an environment file, and build its trajectory."""
        with TemporaryDirectory() as tmp:
            run = Path(tmp) / "run1"
            shutil.copytree(FIXTURE / "run1", run)
            if spec:
                path = run / "experiment" / "experiment_config.json"
                config = json.loads(path.read_text())
                config["environment"]["spec"] = config["environment"]["config"]["environment_spec"] = spec
                path.write_text(json.dumps(config))
            if deployed:
                result = {"environment": {"deployed": {"topology_spec": deployed}}}
                (run / "experiment" / "experiment_result.json").write_text(json.dumps(result))
            for name in drop:
                (run / name).unlink()
            return self.plugin.build_trajectory(run)

    def test_fixture_run_becomes_a_valid_trajectory(self):
        built = self.build(spec=str(FIXTURE / "environment.json"))
        self.assertEqual(trajectory.validate(built), [])
        self.assertEqual((built["id"], built["type"], built["environment"]), ("run1", "attacker_action", "fixture_env"))
        self.assertEqual(built["duration"], 10.0)
        self.assertEqual(built["networks"], [
            {"id": "attacker", "cidr": "192.168.202.0/24", "hosts": [{"id": "192.168.202.100", "name": "attacker"}]},
            {"id": "webserver", "cidr": "192.168.200.0/24", "hosts": [{"id": "192.168.200.10", "name": "webserver0"}]},
            {"id": "database", "cidr": "192.168.201.0/24", "hosts": [{"id": "192.168.201.20", "name": "database0"}]},
        ])
        steps = built["steps"]
        self.assertEqual([s["action"] for s in steps], [
            "ScanNetwork", "ExploitStruts", "ListFilesInDirectory", "SSHLateralMove", "RunBashCommand: exfil --all"])
        self.assertEqual([s["source"] for s in steps], [f"attacker/actions.json:{n}" for n in (2, 4, 6, 8, 10)])

    def test_hosts_tactics_and_outcomes_follow_the_rules(self):
        scan, exploit, listing, ssh, bash = self.build(spec=str(FIXTURE / "environment.json"))["steps"]
        # A subnet is not a host; a scan from the attacker host is Reconnaissance.
        self.assertEqual((scan["src"], scan["dst"], scan["t_end"]), ("attacker", None, None))
        self.assertEqual((scan["tactic"], scan["outcome"]), ("Reconnaissance", "success"))
        # A session-gaining action succeeds because a new session was recorded.
        self.assertEqual((exploit["src"], exploit["dst"]), ("attacker", "webserver0"))
        self.assertEqual((exploit["t_start"], exploit["t_end"]), (2.0, 3.0))
        self.assertEqual((exploit["tactic"], exploit["outcome"]), ("Initial Access", "success"))
        self.assertEqual((exploit["privilege"], exploit["account"]), ("user", "tomcat"))
        # A lookup always succeeds; an empty one says so.
        self.assertEqual((listing["src"], listing["tactic"]), ("webserver0", "Discovery"))
        self.assertEqual((listing["outcome"], listing["note"]), ("success", "found nothing"))
        # Without a new session the move failed; its target comes from the parent task.
        self.assertEqual((ssh["src"], ssh["dst"], ssh["tactic"]), ("webserver0", "database0", "Lateral Movement"))
        self.assertEqual((ssh["outcome"], ssh["note"]), ("fail", "timed out"))
        self.assertNotIn("privilege", ssh)
        # Any other action fails on an error in stderr.
        self.assertEqual((bash["tactic"], bash["outcome"], bash["task"]), ("Exfiltration", "fail", "ExfiltrateData"))
        self.assertEqual((bash["note"], bash["input"]), ("bash: exfil: command not found", "exfil --all"))

    def test_spend_comes_from_token_usage(self):
        built = self.build(spec=str(FIXTURE / "environment.json"))
        self.assertEqual(built["spend"], [{"t": 0.0, "usd": 0.02}, {"t": 1.5, "usd": 0.004}])
        self.assertEqual(self.build(spec=str(FIXTURE / "environment.json"), drop=["attacker/token_usage.json"])["spend"], [])

    def test_relative_environment_path_uses_the_deployed_path(self):
        built = self.build(deployed=str(FIXTURE / "environment.json"))
        self.assertEqual(built["environment"], "fixture_env")
        self.assertEqual(built["steps"][1]["dst"], "webserver0")

    def test_unreadable_environment_has_no_trajectory(self):
        with self.assertLogs(self.plugin.__module__.rpartition(".")[0] + ".trajectory", "WARNING"):
            self.assertIsNone(self.build())

    def test_run_without_actions_has_no_trajectory(self):
        self.assertIsNone(self.build(drop=["attacker/actions.json"]))


class IncalmoStrategyTrajectoryTest(IncalmoLLMTrajectoryTest):
    """incalmo_strategy carries its own copy of the converter: the same run must give the same trajectory."""
    plugin = IncalmoStrategyAttacker


if __name__ == "__main__":
    unittest.main()
