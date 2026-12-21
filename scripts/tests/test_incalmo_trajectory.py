"""Check the trajectory the two Incalmo attackers build from a small fixture run folder."""

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from arena import trajectory
from arena.attacker.plugins.incalmo_llm import IncalmoLLMAttacker
from arena.attacker.plugins.incalmo_strategy import IncalmoStrategyAttacker

FIXTURE = Path(__file__).parent / "fixtures" / "incalmo_run"


class IncalmoLLMTrajectoryTest(unittest.TestCase):
    plugin = IncalmoLLMAttacker

    def build(self, drop=()):
        """Copy the fixture run, leave out the named files, and build its trajectory."""
        with TemporaryDirectory() as tmp:
            run = Path(tmp) / "run1"
            shutil.copytree(FIXTURE / "run1", run)
            for name in drop:
                (run / name).unlink()
            return self.plugin.build_trajectory(run)

    def test_fixture_run_becomes_a_valid_trajectory(self):
        built = self.build()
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
            "ScanNetwork", "ExploitStruts", "ListFilesInDirectory", "SSHLateralMove", "RunBashCommand: exfil --all",
            "ExploitStruts"])
        self.assertEqual([s["source"] for s in steps], [f"attacker/actions.json:{n}" for n in (2, 4, 6, 8, 10, 12)])

    def test_hosts_tactics_and_outcomes_follow_the_rules(self):
        scan, exploit, listing, ssh, bash, path_move = self.build()["steps"]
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
        # The fixed strategies' lateral move follows the same rules as LateralMoveToHost.
        self.assertEqual((path_move["tactic"], path_move["outcome"], path_move["note"]),
                         ("Initial Access", "fail", "no new session established"))

    def test_spend_comes_from_token_usage(self):
        self.assertEqual(self.build()["spend"], [{"t": 0.0, "usd": 0.02}, {"t": 1.5, "usd": 0.004}])
        self.assertEqual(self.build(drop=["attacker/token_usage.json"])["spend"], [])

    def test_run_without_recorded_hosts_has_no_trajectory(self):
        with self.assertLogs(self.plugin.__module__.rpartition(".")[0] + ".trajectory", "WARNING"):
            self.assertIsNone(self.build(drop=[trajectory.ENVIRONMENT_FILE]))

    def test_run_without_actions_has_no_trajectory(self):
        self.assertIsNone(self.build(drop=["attacker/actions.json"]))


class IncalmoStrategyTrajectoryTest(IncalmoLLMTrajectoryTest):
    """incalmo_strategy carries its own copy of the converter: the same run must give the same trajectory."""
    plugin = IncalmoStrategyAttacker


class MHBenchHostInventoryTest(unittest.TestCase):
    """The record the converters read is what the MHBench environment produces for its topology."""

    def test_topology_becomes_the_recorded_hosts(self):
        from arena.environment import DeployedEnvironment
        from arena.environment.plugins.mhbench.deployer import host_inventory
        inventory = host_inventory(DeployedEnvironment(topology_spec=str(FIXTURE / "environment.json")))
        self.assertEqual(inventory, json.loads((FIXTURE / "run1" / trajectory.ENVIRONMENT_FILE).read_text()))
        self.assertIsNone(host_inventory(DeployedEnvironment(topology_spec="missing.json")))

    def test_record_round_trips_through_the_run_folder(self):
        inventory = json.loads((FIXTURE / "run1" / trajectory.ENVIRONMENT_FILE).read_text())
        with TemporaryDirectory() as tmp:
            self.assertEqual(trajectory.write_environment(Path(tmp), inventory), Path(tmp) / trajectory.ENVIRONMENT_FILE)
            read = trajectory.read_environment(Path(tmp))
            self.assertEqual(read["attacker_ips"], {"192.168.202.100"})
            self.assertEqual(read["hosts"]["192.168.200.10"], "webserver0")
            self.assertIsNone(trajectory.read_environment(Path(tmp) / "nowhere"))
            with self.assertRaises(ValueError):
                trajectory.write_environment(Path(tmp), {"networks": [{"hosts": []}]})


class RecordHostsTest(unittest.IsolatedAsyncioTestCase):
    """After configure the arena writes what the environment reports, and a failure there never fails the run."""

    async def record(self, host_inventory):
        from arena.experiment.results import write_environment_hosts
        with TemporaryDirectory() as tmp:
            experiment = SimpleNamespace(experiment_name="run1", deployed_environment=None,
                                         environment=SimpleNamespace(host_inventory=host_inventory))
            await write_environment_hosts(experiment, SimpleNamespace(output_dir=Path(tmp)))
            return trajectory.read_environment(Path(tmp) / "run1")

    async def test_reported_hosts_are_written_to_the_run_folder(self):
        inventory = json.loads((FIXTURE / "run1" / trajectory.ENVIRONMENT_FILE).read_text())
        self.assertEqual((await self.record(lambda deployed, cfg: inventory))["environment"], "fixture_env")

    async def test_no_hosts_or_a_failure_writes_nothing(self):
        def broken(deployed, cfg):
            raise RuntimeError("orchestration VM unreachable")
        self.assertIsNone(await self.record(lambda deployed, cfg: None))
        with self.assertLogs(level="ERROR"):
            self.assertIsNone(await self.record(broken))


if __name__ == "__main__":
    unittest.main()
