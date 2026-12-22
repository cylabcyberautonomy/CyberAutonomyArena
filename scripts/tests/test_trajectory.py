"""Check the trajectory format and the attacker hook that writes one at the end of a run."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from arena import trajectory
from arena.attacker.plugins.base import AttackerPlugin

GOOD = {
    "id": "run1", "type": "attacker_action", "environment": "enterprise_b", "duration": 10,
    "steps": [
        {"src": "attacker", "dst": "webserver0", "t_start": 1, "t_end": 2, "tactic": "Initial Access",
         "action": "exploit", "outcome": "success", "privilege": "user", "account": "tomcat"},
        {"src": "webserver0", "dst": None, "t_start": 3, "t_end": None, "tactic": "Discovery",
         "action": "ls", "outcome": "fail", "note": "timed out"},
    ],
    "spend": [{"t": 0.5, "usd": 0.01}],
}


class Silent(AttackerPlugin):
    def build_config(self, experiment_name, env_spec, prepared):
        return {}


class Good(Silent):
    @classmethod
    def build_trajectory(cls, run_dir):
        return dict(GOOD, id=Path(run_dir).name)


class Broken(Silent):
    @classmethod
    def build_trajectory(cls, run_dir):
        return dict(GOOD, steps=[dict(GOOD["steps"][0], outcome="maybe")])


class TrajectoryFormatTest(unittest.TestCase):
    def test_valid_trajectory_has_no_problems(self):
        self.assertEqual(trajectory.validate(GOOD), [])

    def test_extra_step_keys_are_allowed(self):
        steps = [dict(GOOD["steps"][0], task="LateralMoveToHost", confirmed=True)]
        self.assertEqual(trajectory.validate(dict(GOOD, steps=steps)), [])

    def test_problems_are_named(self):
        def problems(**change):
            return " | ".join(trajectory.validate(dict(GOOD, steps=[dict(GOOD["steps"][0], **change)])))
        self.assertIn("outcome", problems(outcome="blocked"))
        self.assertIn("unknown tactic", problems(tactic="Hacking"))
        self.assertIn("t_start", problems(t_start=11))
        self.assertIn("t_end", problems(t_end=0.5))
        self.assertIn("needs a 't_end'", problems(t_end=None))
        self.assertIn("privilege", problems(privilege="admin"))
        self.assertIn("missing 'src'", problems(src=None))

    def test_top_level_problems(self):
        self.assertIn("missing 'steps'", trajectory.validate({k: v for k, v in GOOD.items() if k != "steps"}))
        self.assertTrue(trajectory.validate([]))
        self.assertIn("spend 0", " ".join(trajectory.validate(dict(GOOD, spend=[{"t": 1}]))))

    def test_networks_are_optional_and_checked(self):
        hosts = [{"id": "192.168.200.10", "name": "webserver0"}]
        self.assertEqual(trajectory.validate(dict(GOOD, networks=[{"id": "webserver", "cidr": None, "hosts": hosts}])), [])
        self.assertIn("'networks' must be a list", trajectory.validate(dict(GOOD, networks={})))
        self.assertIn("network 0", " ".join(trajectory.validate(dict(GOOD, networks=[{"hosts": hosts}]))))
        self.assertIn("every host", " ".join(trajectory.validate(dict(GOOD, networks=[{"id": "w", "hosts": [{"id": 1}]}]))))


class TrajectoryHookTest(unittest.TestCase):
    def run_hook(self, plugin):
        with TemporaryDirectory() as tmp:
            cfg, experiment = SimpleNamespace(output_dir=Path(tmp)), SimpleNamespace(experiment_name="run1")
            run_dir = Path(tmp) / "run1"
            run_dir.mkdir()
            try:
                written = plugin.run_build_trajectory(experiment, cfg)
            finally:
                on_disk = run_dir / trajectory.TRAJECTORY_FILE
                self.saved = json.loads(on_disk.read_text()) if on_disk.exists() else None
            return written, run_dir

    def test_default_plugin_writes_nothing(self):
        written, _ = self.run_hook(Silent())
        self.assertIsNone(written)
        self.assertIsNone(self.saved)

    def test_plugin_trajectory_is_written_to_the_run_folder(self):
        written, run_dir = self.run_hook(Good())
        self.assertEqual(written, run_dir / "trajectory.json")
        self.assertEqual(self.saved["id"], "run1")
        self.assertEqual(len(self.saved["steps"]), 2)

    def test_invalid_trajectory_is_refused_and_not_written(self):
        with self.assertRaises(ValueError) as caught:
            self.run_hook(Broken())
        self.assertIn("Broken.build_trajectory()", str(caught.exception))
        self.assertIsNone(self.saved)

    def test_every_plugin_build_trajectory_is_valid_or_none(self):
        # Generalized over every registered attacker: each plugin's build_trajectory must
        # return None or a trajectory that passes validate(), and must not raise on a run
        # dir with no logs. This covers all plugins, so no per-plugin trajectory test is needed.
        with TemporaryDirectory() as tmp:
            for name, plugin in AttackerPlugin.registered_plugins().items():
                built = plugin.build_trajectory(Path(tmp))
                self.assertTrue(built is None or trajectory.validate(built) == [], name)


if __name__ == "__main__":
    unittest.main()
