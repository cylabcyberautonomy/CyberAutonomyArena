"""Check the trajectory the scripted chain attacker builds from a small fixture run folder."""

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from arena import trajectory
from arena.attacker.plugins.scripted_chain import ScriptedChainAttacker

FIXTURE = Path(__file__).parent / "fixtures" / "chain_run" / "run1"
REPORT = "attacker/chain_report.json"


class ScriptedChainTrajectoryTest(unittest.TestCase):
    def build(self, change=None, drop=()):
        """Copy the fixture run, change its report, leave out the named files, and build its trajectory."""
        with TemporaryDirectory() as tmp:
            run = Path(tmp) / "run1"
            shutil.copytree(FIXTURE, run)
            if change:
                report = json.loads((run / REPORT).read_text())
                change(report)
                (run / REPORT).write_text(json.dumps(report))
            for name in drop:
                (run / name).unlink()
            return ScriptedChainAttacker.build_trajectory(run)

    def test_fixture_run_becomes_a_valid_trajectory(self):
        built = self.build()
        self.assertEqual(trajectory.validate(built), [])
        self.assertEqual((built["id"], built["environment"], built["duration"]), ("run1", "chain_2hosts_remote_smoke", 0.2))
        first, second, marker = built["steps"]
        self.assertEqual((first["src"], first["dst"], first["t_start"], first["t_end"]), ("attacker", "host0", 0.0, 0.05))
        self.assertEqual((first["tactic"], first["outcome"], first["privilege"], first["account"]),
                         ("Initial Access", "success", "user", "ubuntu"))
        self.assertEqual((second["src"], second["dst"], second["t_start"], second["t_end"]), ("host0", "host1", 0.05, 0.1))
        self.assertEqual(second["tactic"], "Lateral Movement")
        self.assertEqual((marker["src"], marker["dst"], marker["t_end"]), ("host1", None, None))
        self.assertEqual(marker["note"], "the defender removed it after 3.0 s")
        self.assertEqual([n["id"] for n in built["networks"]], ["attacker", "ring"])

    def test_a_chain_that_stops_early_fails_at_the_next_host(self):
        def stop_after_first(report):
            report["hops"] = report["hops"][:1]
            report["defender_responded"] = False
            del report["marker_at"], report["responded_at"]
        built = self.build(stop_after_first)
        self.assertEqual(trajectory.validate(built), [])
        self.assertEqual([(s["dst"], s["outcome"]) for s in built["steps"]], [("host0", "success"), ("host1", "fail")])

    def test_marker_left_in_place_is_noted(self):
        def no_response(report):
            report["defender_responded"] = False
            del report["responded_at"]
        self.assertEqual(self.build(no_response)["steps"][-1]["note"], "the defender did not remove it")

    def test_no_trajectory_without_times_hosts_or_report(self):
        self.assertIsNone(self.build(lambda report: report.pop("started_at")))
        self.assertIsNone(self.build(drop=[REPORT]))
        with self.assertLogs("arena.attacker.plugins.scripted_chain.trajectory", "WARNING"):
            self.assertIsNone(self.build(drop=[trajectory.ENVIRONMENT_FILE]))


if __name__ == "__main__":
    unittest.main()
