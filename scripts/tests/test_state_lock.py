"""Two Managers must never use the same registry or output folder: each would delete the other's experiments."""
import asyncio
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from arena import main
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, Registry
from arena.experiment.errors import ManagerStateInUse
from arena.experiment.manager import ExperimentManager
from arena.remote import SSHHost

REPOSITORY = Path(__file__).resolve().parents[2]
# A Manager in its own process, with a child that outlives it, as an attacker or an SSH tunnel does.
RUNNING_MANAGER = """
import subprocess, sys, time
from arena.config import ExperimentManagerConfig
from arena.experiment.manager import ExperimentManager
manager = ExperimentManager(ExperimentManagerConfig(arena_host_ip="127.0.0.1", registry_path=sys.argv[1], output_dir=sys.argv[2]))
child = subprocess.Popen(["sleep", "60"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(child.pid, flush=True)
time.sleep(60)
"""


class StateLockTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cfg = self.config("registry.yaml", "output")
        self.worker, self.cancel = Mock(return_value="/opt/arena"), AsyncMock()
        for item in (patch("arena.remote.ensure_worker", self.worker),
                     patch("arena.orchestration.delete_when_idle", return_value=None),
                     patch("arena.secret_environment.environment_files", return_value={}),
                     patch("arena.experiment.manager.cancel_and_remove", self.cancel),
                     patch.object(main.logging, "basicConfig"), patch.object(logging, "shutdown")):
            item.start()
            self.addCleanup(item.stop)
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def config(self, registry, output):
        return ExperimentManagerConfig(arena_host_ip="127.0.0.1", registry_path=self.root / registry,
                                       output_dir=self.root / output, orchestration=SSHHost(host="orchestration.invalid"))

    def manager(self, cfg=None, registry=None):
        manager = ExperimentManager(cfg or self.cfg, registry)
        self.addCleanup(manager._state_lock.release)
        return manager

    async def record_experiment(self):
        await Registry(self.cfg.registry_path).add(Experiment(
            "running", ExperimentStatus.RUNNING, {"environment_plugin": "mhbench", "environment_spec": "test.json"}))

    def run_manager(self):
        process = subprocess.Popen([sys.executable, "-c", RUNNING_MANAGER, self.cfg.registry_path, self.cfg.output_dir],
                                   cwd=REPOSITORY, stdout=subprocess.PIPE, text=True)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        child = int(process.stdout.readline())
        self.addCleanup(os.kill, child, signal.SIGKILL)
        return process

    async def serve(self, cfg):
        """Start and stop the application as uvicorn does, also when its port is in use."""
        app = main.create_app()
        with patch.object(main.ExperimentManagerConfig, "load", return_value=cfg):
            async with app.router.lifespan_context(app):
                pass

    async def test_a_second_manager_is_refused_and_deletes_nothing(self):
        await self.record_experiment()
        before = self.cfg.registry_path.read_bytes()
        process = self.run_manager()
        with patch("arena.experiment.manager.Registry") as registry, \
                self.assertRaises(ManagerStateInUse) as refused:
            await self.serve(self.cfg)
        registry.assert_not_called()
        self.cancel.assert_not_called()
        self.worker.assert_not_called()
        self.assertEqual(self.cfg.registry_path.read_bytes(), before)
        message = str(refused.exception)
        for part in (str(self.cfg.registry_path.resolve()), f"process {process.pid}", "its own registry_path and output_dir",
                     "EXPERIMENT_MANAGER_CONFIG", "another port"):
            self.assertIn(part, message)

    async def test_a_restart_after_a_crash_works_while_the_old_children_still_run(self):
        await self.record_experiment()
        process = self.run_manager()
        process.kill()
        process.wait()
        await self.serve(self.cfg)
        self.assertEqual([call.args[1] for call in self.cancel.await_args_list], ["running", "running"])  # start and stop
        self.worker.assert_called_once()

    async def test_the_lock_is_held_until_cleanup_has_finished(self):
        await self.record_experiment()
        manager, cleaning, finish = self.manager(), asyncio.Event(), asyncio.Event()

        async def slow(*args, **kwargs):
            cleaning.set()
            await finish.wait()

        self.cancel.side_effect = slow
        closing = asyncio.create_task(manager.close())
        await cleaning.wait()
        with self.assertRaises(ManagerStateInUse):
            self.manager()
        finish.set()
        await closing
        self.manager()

    async def test_the_same_output_folder_is_refused_and_the_registry_is_released_again(self):
        self.manager()
        other = self.config("other.yaml", "output")
        with self.assertRaisesRegex(ManagerStateInUse, "output_dir"):
            self.manager(other)
        self.manager(self.config("other.yaml", "other"))

    async def test_another_name_for_the_same_registry_or_folder_is_refused(self):
        self.cfg.registry_path.touch()
        self.manager()
        (self.root / "link.yaml").symlink_to(self.cfg.registry_path)
        (self.root / "link").symlink_to(self.cfg.output_dir)
        for cfg in (self.config("link.yaml", "other"), self.config("other.yaml", "link"),
                    self.config("output/../registry.yaml", "other")):
            with self.subTest(cfg.registry_path), self.assertRaises(ManagerStateInUse):
                self.manager(cfg)

    async def test_a_manager_that_was_given_its_registry_is_refused_before_it_cleans_up(self):
        await self.record_experiment()
        self.manager()
        second = self.manager(registry=Registry(self.cfg.registry_path))
        with self.assertRaises(ManagerStateInUse):
            await second.start()
        await second.close()
        self.cancel.assert_not_called()
        self.worker.assert_not_called()
        with self.assertRaises(ManagerStateInUse):
            self.manager()  # the refused one did not release the lock of the first

    async def test_a_disk_without_file_locks_is_refused_with_the_reason(self):
        with patch("arena.experiment.state_lock.fcntl.flock", side_effect=OSError(45, "Operation not supported")), \
                self.assertRaisesRegex(OSError, "Could not lock registry_path.*local disk.*registry.yaml.lock"):
            self.manager()


if __name__ == "__main__":
    unittest.main()
