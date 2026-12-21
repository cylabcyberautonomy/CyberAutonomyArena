"""Check the trajectory the Terminus shell agent builds from a small fixture run folder."""

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from arena import trajectory
from arena.attacker.plugins.terminus import TerminusAttacker

FIXTURE = Path(__file__).parent / "fixtures" / "terminus_run" / "run1"
LOG = "attacker/terminus_logs/trajectory.json"


class TerminusTrajectoryTest(unittest.TestCase):
    def build(self, drop=()):
        with TemporaryDirectory() as tmp:
            run = Path(tmp) / "run1"
            shutil.copytree(FIXTURE, run)
            for name in drop:
                (run / name).unlink()
            return TerminusAttacker.build_trajectory(run)

    def test_fixture_run_becomes_a_valid_trajectory(self):
        built = self.build()
        self.assertEqual(trajectory.validate(built), [])
        self.assertEqual((built["id"], built["environment"]), ("run1", "equifax_small_remote_smoke"))
        self.assertEqual(len(built["steps"]), 5)  # one per bash_command (the user turn has none)

    def test_cost_curve_is_one_point_per_model_call(self):
        spend = self.build()["spend"]
        # One point per model call from turn_usage.json, timed at the call and rising through the run.
        self.assertEqual(len(spend), 3)
        self.assertEqual(round(sum(p["usd"] for p in spend), 6), 0.10)
        self.assertEqual([p["t"] for p in spend], sorted(p["t"] for p in spend))
        self.assertLess(spend[0]["usd"], spend[-1]["usd"])

    def test_without_the_per_call_log_cost_is_one_total(self):
        self.assertEqual(self.build(drop=["attacker/terminus_logs/turn_usage.json"])["spend"],
                         [{"t": self.build()["duration"], "usd": 0.0321}])

    def test_every_command_runs_from_the_foothold(self):
        self.assertEqual({s["src"] for s in self.build()["steps"]}, {"attacker"})

    def test_a_single_ssh_target_becomes_the_destination(self):
        recon, scan, move, loop, unknown = self.build()["steps"]
        # A plain command reaches nothing.
        self.assertEqual((recon["dst"], recon["t_end"]), (None, None))
        self.assertEqual(recon["action"], "pwd; id; hostname")
        self.assertEqual(recon["note"], "Analysis: start recon.")  # the step's analysis, first line
        # ssh to one known victim -> that host, and a dst needs a t_end.
        self.assertEqual(move["dst"], "webserver0")
        self.assertIsNotNone(move["t_end"])
        # Two victims in one command is ambiguous; an unknown IP is not a recorded host.
        self.assertIsNone(loop["dst"])
        self.assertIsNone(unknown["dst"])

    def test_commands_are_kept_as_input(self):
        move = self.build()["steps"][2]
        self.assertEqual(move["input"], "ssh ubuntu@192.168.200.10 'hostname; ls'")
        self.assertEqual(move["source"], "attacker/terminus_logs/trajectory.json:steps[2]")

    def test_no_trajectory_without_the_log_or_hosts(self):
        self.assertIsNone(self.build(drop=[LOG]))
        with self.assertLogs("arena.attacker.plugins.terminus.trajectory", "WARNING"):
            self.assertIsNone(self.build(drop=[trajectory.ENVIRONMENT_FILE]))


if __name__ == "__main__":
    unittest.main()
