"""Velociraptor must be deployed and armed by setup(), or fail the experiment."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.config import ExperimentManagerConfig
from arena.defender.env_spec import DefenderBox, DefenderEnvSpec, DefenderHost, DefenderSetupAccess
from arena.defender.lifecycle import DefenderLifecycle, DefenderSignal
from arena.defender.plugins.velociraptor import VelociraptorDefenderPlugin
from arena.defender.plugins.velociraptor import plugin as velociraptor

RUNNER = Path(velociraptor.__file__).parent / "runner.py"
ARMED = "import json,sys,time,pathlib; c=json.load(open(sys.argv[1])); " \
        "pathlib.Path(c['log_dir'],'defender_ready').write_text('1'); time.sleep(60)"


class VelociraptorDefenderTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=self.root)
        self.plugin = VelociraptorDefenderPlugin(type="velociraptor")
        self.signals = []
        self.experiment = SimpleNamespace(
            experiment_name="velo", defender_pid=None, _bastion_ip="192.0.2.1",
            _defender_env_spec=DefenderEnvSpec(
                box=DefenderBox(ip="10.0.9.5"),
                hosts=[DefenderHost(name="web", ip="10.0.2.4"), DefenderHost(name="db", ip="10.0.2.5")]),
            _defender_access=[DefenderSetupAccess(name="web", host="10.0.2.4", ssh_key="/keys/defender"),
                              DefenderSetupAccess(host="10.0.9.5", ssh_key="/keys/defender")],
            _defender_lifecycle=DefenderLifecycle(on_emit=self.record))
        configs = {"server_yaml": "s", "client_yaml": "c", "api_yaml": "a", "api_user": "u", "api_password": "p"}
        self.play = patch.object(velociraptor.deploy, "run_play").start()
        patch.object(velociraptor.deploy, "generate_configs", return_value=configs).start()
        patch.object(VelociraptorDefenderPlugin, "_code_dir", return_value=self.root).start()
        patch("arena.defender.plugins.base.in_worker", return_value=True).start()
        self.addCleanup(patch.stopall)
        self.addCleanup(velociraptor._PROCS.clear)

    def record(self, signal, *args, **kwargs):
        self.signals.append(signal)

    def runner(self, code):
        """Replace the real runner with a small local script that receives the same config path."""
        import asyncio

        async def launch(_self, config_path, *_):
            self.launches += 1
            return await asyncio.create_subprocess_exec(sys.executable, "-c", code, str(config_path))
        self.launches = 0
        return patch.object(VelociraptorDefenderPlugin, "run", launch)

    async def test_run_setup_deploys_and_start_reuses_the_armed_runner(self):
        with self.runner(ARMED):
            prepared = await self.plugin.run_setup(self.experiment, self.cfg)
            config_path = self.root / "velo/defender/defender_config.json"
            process = await self.plugin.run_start(self.experiment, prepared, config_path, self.cfg)
        self.addAsyncCleanup(process.wait)
        self.addCleanup(process.kill)
        self.play.assert_called_once()
        self.assertEqual(self.play.call_args.kwargs["action"], "install")
        self.assertEqual(self.play.call_args.kwargs["victims"], [("web", "10.0.2.4"), ("db", "10.0.2.5")])
        built = json.loads(config_path.read_text())
        self.assertEqual((built["server_ip"], built["expected_clients"], built["ssh_key"]),
                         ("10.0.9.5", 2, "/keys/defender"))
        self.assertEqual(self.launches, 1)
        self.assertEqual(process.pid, self.experiment.defender_pid)
        self.assertIsNone(process.returncode)
        self.assertIn(DefenderSignal.READY, self.signals)

    async def test_runner_that_dies_before_arming_fails_setup(self):
        with self.runner("raise SystemExit(1)"), self.assertRaisesRegex(RuntimeError, "before arming"):
            await self.plugin.run_setup(self.experiment, self.cfg)
        self.assertIn(DefenderSignal.FAILED, self.signals)
        self.assertNotIn(DefenderSignal.READY, self.signals)

    async def test_failed_deployment_never_launches_the_runner(self):
        self.play.side_effect = RuntimeError("play failed")
        with self.runner(ARMED), self.assertRaisesRegex(RuntimeError, "play failed"):
            await self.plugin.run_setup(self.experiment, self.cfg)
        self.assertEqual(self.launches, 0)
        self.assertNotIn(DefenderSignal.READY, self.signals)

    def run_runner(self, ssh_script, ready_timeout):
        """Run the real runner.py against a fake ssh executable, with a bound on the poll loop."""
        ssh = self.root / "bin/ssh"
        ssh.parent.mkdir()
        ssh.write_text(f"#!{sys.executable}\n{ssh_script}")
        ssh.chmod(0o755)
        config = self.root / "config.json"
        config.write_text(json.dumps({
            "experiment_name": "velo", "log_dir": str(self.root), "ssh_key": "/keys/defender",
            "install_dir": "/opt/velociraptor", "server_ip": "10.0.9.5", "expected_clients": 1,
            "ready_timeout": ready_timeout, "poll_interval": 0.1}))
        return subprocess.Popen([sys.executable, str(RUNNER), str(config)],
                                env={"PATH": str(ssh.parent)}, stdout=subprocess.DEVNULL)

    def test_runner_exits_nonzero_without_marker_when_clients_do_not_enroll(self):
        process = self.run_runner("print('[]')", 0.1)
        self.assertEqual(process.wait(timeout=20), 1)
        self.assertFalse((self.root / "defender_ready").exists())

    def test_runner_exits_nonzero_without_marker_when_monitoring_fails(self):
        process = self.run_runner(
            "import sys\nprint('[]' if 'add_client_monitoring' in sys.argv[-1] "
            "else '[{\"client_id\": \"C.1\", \"host\": \"web\"}]')", 10)
        self.assertEqual(process.wait(timeout=20), 1)
        self.assertFalse((self.root / "defender_ready").exists())

    def test_runner_arms_once_every_client_is_enrolled(self):
        import time
        process = self.run_runner("print('[{\"client_id\": \"C.1\", \"host\": \"web\"}]')", 10)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 20
        while not (self.root / "defender_ready").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue((self.root / "defender_ready").exists())
        process.terminate()
        self.assertEqual(process.wait(timeout=20), 0)


if __name__ == "__main__":
    unittest.main()
