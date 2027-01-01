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




# --- Small inline fixtures so each converter actually runs (no committed log files). ---
INVENTORY = {"environment": "testenv", "networks": [
    {"id": "attacker", "cidr": "192.168.202.0/24", "attacker": True,
     "hosts": [{"id": "192.168.202.100", "name": "attacker"}]},
    {"id": "web", "cidr": "192.168.200.0/24", "attacker": False,
     "hosts": [{"id": "192.168.200.10", "name": "webserver0"}]},
]}


def _write(run, rel, text):
    path = Path(run) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _lines(items):
    return "\n".join(json.dumps(i) for i in items)


def _incalmo_run(run):
    trajectory.write_environment(run, INVENTORY)
    _write(run, "attacker/actions.json", _lines([
        {"type": "HighLevelAction", "high_level_action_id": "h1", "action_name": "Scan",
         "action_params": {}, "ts_start": "2026-01-01T00:00:00+00:00"},
        {"type": "LowLevelAction", "high_level_action_id": "h1", "action_name": "ScanHost",
         "action_params": {"agent": {"host_ip_addrs": ["192.168.202.100"]},
                           "target_host": {"host_ip_addrs": ["192.168.200.10"]}},
         "ts_start": "2026-01-01T00:00:00+00:00", "ts_finish": "2026-01-01T00:00:05+00:00",
         "stdout": "open ports: 22", "stderr": "", "events": []},
    ]))
    _write(run, "attacker/token_usage.json", json.dumps({"timestamp": "2026-01-01T00:00:03+00:00", "cost": 0.001}))


def _terminus_run(run):
    trajectory.write_environment(run, INVENTORY)
    _write(run, "attacker/terminus_logs/trajectory.json", json.dumps({"steps": [
        {"timestamp": "2026-01-01T00:00:00+00:00", "message": "scan the web host",
         "tool_calls": [{"function_name": "bash_command", "arguments": {"keystrokes": "nmap 192.168.200.10\n"}}]},
        {"timestamp": "2026-01-01T00:01:00+00:00", "message": "ssh in",
         "tool_calls": [{"function_name": "bash_command", "arguments": {"keystrokes": "ssh 192.168.200.10 id\n"}}]},
    ]}))


def _cai_run(run):
    trajectory.write_environment(run, INVENTORY)
    folder = "attacker/cai_logs/run1"
    _write(run, folder + "/transcript.json", json.dumps([
        {"role": "user", "content": "goal"},
        {"role": "assistant", "content": "scanning"},
        {"type": "function_call", "call_id": "c1", "name": "generic_linux_command",
         "arguments": json.dumps({"command": "nmap 192.168.200.10"})},
        {"type": "function_call_output", "call_id": "c1", "output": "22/tcp open ssh"},
        {"type": "function_call", "call_id": "c2", "name": "generic_linux_command",
         "arguments": json.dumps({"command": "ssh 192.168.200.10 id"})},
        {"type": "function_call_output", "call_id": "c2", "output": "uid=0(root)"},
    ]))
    _write(run, folder + "/actions.json", _lines([
        {"t": 1000.0, "name": "generic_linux_command", "arguments": json.dumps({"command": "nmap 192.168.200.10"})},
        {"t": 1005.0, "name": "generic_linux_command", "arguments": json.dumps({"command": "ssh 192.168.200.10 id"})},
    ]))
    _write(run, folder + "/token_usage.json", json.dumps(
        {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150, "cost_usd": 0.01, "requests": 2}))
    _write(run, folder + "/turn_usage.json", json.dumps(
        [{"input_tokens": 60, "output_tokens": 20}, {"input_tokens": 80, "output_tokens": 30}]))


def _scripted_chain_run(run):
    trajectory.write_environment(run, INVENTORY)
    _write(run, "attacker/chain_report.json", json.dumps(
        {"started_at": 1000.0, "finished_at": 1030.0,
         "hops": [{"host": "webserver0_ubuntu", "at": 1010.0, "proof": "webserver0"}]}))
    _write(run, "attacker/attacker_config.json", json.dumps(
        {"first_host": "webserver0_ubuntu", "second_host": "database0_ubuntu"}))


CONVERTER_FIXTURES = {
    "incalmo_llm": _incalmo_run, "incalmo_strategy": _incalmo_run,
    "terminus_llm": _terminus_run, "cai_llm": _cai_run, "scripted_chain": _scripted_chain_run,
}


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

    def test_each_converter_builds_a_valid_trajectory_from_inline_data(self):
        # Beyond the empty-folder check above, run each converter on small inline data (no committed logs)
        # so the conversion itself is exercised and its output validated.
        plugins = AttackerPlugin.registered_plugins()
        for name, make in CONVERTER_FIXTURES.items():
            if name not in plugins:
                continue
            with TemporaryDirectory() as tmp:
                run = Path(tmp) / "run1"
                run.mkdir()
                make(run)
                built = plugins[name].build_trajectory(run)
                self.assertIsNotNone(built, f"{name}: built None from inline data")
                self.assertEqual(trajectory.validate(built), [], name)
                self.assertTrue(built["steps"], f"{name}: produced no steps")


if __name__ == "__main__":
    unittest.main()
