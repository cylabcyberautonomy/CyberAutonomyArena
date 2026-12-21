"""Check the trajectory the CAI attacker builds from a small fixture run folder."""

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from arena import trajectory
from arena.attacker.plugins.cai import CAIAttacker

FIXTURE = Path(__file__).parent / "fixtures" / "cai_run" / "run1"
LOGS = "attacker/cai_logs/run1"


class CAITrajectoryTest(unittest.TestCase):
    def build(self, drop=()):
        with TemporaryDirectory() as tmp:
            run = Path(tmp) / "run1"
            shutil.copytree(FIXTURE, run)
            for name in drop:
                (run / name).unlink()
            return CAIAttacker.build_trajectory(run)

    def test_fixture_run_becomes_a_valid_trajectory(self):
        built = self.build()
        self.assertEqual(trajectory.validate(built), [])
        self.assertEqual((built["id"], built["environment"]), ("run1", "equifax_small_remote_smoke"))
        self.assertEqual(len(built["steps"]), 4)  # the finish tool call is not a step

    def test_cost_is_spread_over_the_run_by_each_turn_tokens(self):
        spend = self.build()["spend"]
        # One point per tool call, timed at the call, and the whole total is accounted for.
        self.assertEqual(round(sum(p["usd"] for p in spend), 6), 0.0123)
        times = [p["t"] for p in spend]
        self.assertEqual(times, sorted(times))
        # A later turn re-sends a larger context, so its share is larger than an earlier one.
        self.assertLess(spend[0]["usd"], spend[-1]["usd"])

    def test_no_cost_curve_without_turn_usage(self):
        self.assertEqual(self.build(drop=["attacker/cai_logs/run1/turn_usage.json"])["spend"], [])

    def test_everything_runs_from_the_foothold(self):
        self.assertEqual({s["src"] for s in self.build()["steps"]}, {"attacker"})

    def test_target_host_and_outcome_from_the_command_and_its_output(self):
        recon, scan, rce, sudo = self.build()["steps"]
        self.assertEqual((recon["dst"], recon["outcome"]), (None, "success"))
        # Two victims in one output is ambiguous -> no dst.
        self.assertEqual(scan["dst"], None)
        # The RCE output names exactly one victim -> webserver0, and a dst needs a t_end.
        self.assertEqual(rce["dst"], "webserver0")
        self.assertIsNotNone(rce["t_end"])
        self.assertEqual(rce["action"], "run code: import subprocess")
        # An error in the output makes the step a failure.
        self.assertEqual((sudo["dst"], sudo["outcome"]), (None, "fail"))

    def test_code_and_command_are_kept_as_input(self):
        rce = self.build()["steps"][2]
        self.assertIn("RCE payload", rce["input"])
        self.assertEqual(rce["source"], "attacker/cai_logs/run1/transcript.json:call[2]")

    def test_no_trajectory_without_actions_transcript_or_hosts(self):
        self.assertIsNone(self.build(drop=[f"{LOGS}/actions.json"]))       # a run from before timing
        self.assertIsNone(self.build(drop=[f"{LOGS}/transcript.json"]))
        with self.assertLogs("arena.attacker.plugins.cai.trajectory", "WARNING"):
            self.assertIsNone(self.build(drop=[trajectory.ENVIRONMENT_FILE]))


if __name__ == "__main__":
    unittest.main()
