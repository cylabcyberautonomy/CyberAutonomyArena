"""Failure and cancellation must retain enough state for remote cleanup."""
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from arena.api.experiments import delete_experiment
from arena.experiment import cleanup, scheduling
from arena.experiment.manager import ExperimentManager
from arena.config import ExperimentManagerConfig
from arena.environment.remote import RemoteEnvironment
from arena.environment.lifecycle import EnvironmentSignal
from arena.environment.environment import DeployedEnvironment
from arena.experiment import Experiment, ExperimentStatus, Registry


class RemoteRecoveryTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.cfg = ExperimentManagerConfig(arena_host_ip="127.0.0.1", output_dir=self.root,
                                           registry_path=self.root / "registry.json", max_retries=0)
        self.registry = Registry()
        self.experiment = Experiment("failure-snapshot", ExperimentStatus.CONFIGURED,
                                    {"environment_plugin": "mhbench", "environment_spec": "test.json"})
        await self.registry.add(self.experiment)
        self.manager = ExperimentManager(self.cfg, self.registry)

    async def test_unexpected_remote_spec_error_enters_cleanup(self):
        with patch.object(scheduling, "run_experiment", AsyncMock(side_effect=RuntimeError("remote spec RPC failed"))), \
                patch.object(scheduling, "handle_failure", AsyncMock()) as failure:
            await scheduling.run_experiment_gated(self.manager, self.experiment)
        failure.assert_awaited_once_with(self.manager, self.experiment, "Experiment failed — remote spec RPC failed")

    async def test_cancellation_is_not_reclassified_as_an_experiment_failure(self):
        with patch.object(scheduling, "run_experiment", AsyncMock(side_effect=asyncio.CancelledError)), \
                patch.object(scheduling, "handle_failure", AsyncMock()) as failure:
            with self.assertRaises(asyncio.CancelledError):
                await scheduling.run_experiment_gated(self.manager, self.experiment)
        failure.assert_not_called()

    async def test_failed_attempt_artifact_records_terminal_status(self):
        with patch.object(cleanup, "teardown", AsyncMock(return_value=True)):
            await cleanup.handle_failure(self.manager, self.experiment, "bootstrap failed")
        paths = list((self.root / "failed").glob("*/experiment/experiment_result.json"))
        self.assertEqual(len(paths), 1)
        record = json.loads(paths[0].read_text())
        self.assertEqual(record["experiment"]["status"], "Error")
        self.assertEqual(record["experiment"]["error"], "bootstrap failed")

    async def test_delete_does_not_claim_success_when_range_is_still_tracked(self):
        with patch.object(self.manager, "cancel", AsyncMock()):
            with self.assertRaises(HTTPException) as error:
                await delete_experiment(self.experiment.experiment_name, self.manager)
        self.assertEqual(error.exception.status_code, 503)
        self.assertIs(self.registry.get(self.experiment.experiment_name), self.experiment)

    async def test_cancel_waits_for_inflight_cloud_operation_before_returning(self):
        started, release = threading.Event(), threading.Event()
        environment = RemoteEnvironment(SimpleNamespace())
        def operation(*args, **kwargs):
            started.set()
            release.wait(timeout=5)
            return "provisioned"
        with patch.object(environment, "_call", side_effect=operation):
            task = asyncio.create_task(environment._lifecycle_call(
                "provision", self.cfg, self.experiment, None,
                EnvironmentSignal.DEPLOYING, EnvironmentSignal.DEPLOYED))
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            task.cancel()
            await asyncio.sleep(0.02)
            self.assertFalse(task.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task

    async def test_restart_reloads_range_ownership_and_retries_failed_cleanup(self):
        path = self.root / "registry.json"
        registry = Registry(path)
        self.experiment.deployed_environment = DeployedEnvironment(
            topology_spec="/opt/arena/topology.json", ip="192.168.202.100",
            project_name=self.experiment.experiment_name)
        await registry.add(self.experiment)
        restarted = Registry(path)
        cleanup = AsyncMock(return_value=False)
        manager = ExperimentManager(self.cfg, restarted)
        with patch("arena.experiment.cleanup.teardown", cleanup):
            await manager.clean_slate()
        restored = restarted.get(self.experiment.experiment_name)
        self.assertEqual(restored.deployed_environment.project_name, self.experiment.experiment_name)
        self.assertEqual(restored.status, ExperimentStatus.ERROR)
        cleanup.assert_awaited_once_with(manager, restored)
        manager._state_lock.release()  # as when its process ends
        # A second restart must still know which range needs cleanup.
        restarted = Registry(path)
        cleanup = AsyncMock(return_value=True)
        manager = ExperimentManager(self.cfg, restarted)
        with patch("arena.experiment.cleanup.teardown", cleanup):
            await manager.clean_slate()
        self.assertEqual(Registry(path).load(), [])
        self.assertEqual(cleanup.await_count, 1)

    async def test_restart_forgets_completed_range_without_repeating_teardown(self):
        path = self.root / "registry.json"
        registry = Registry(path)
        self.experiment.teardown_finished_at = datetime.now(timezone.utc)
        await registry.add(self.experiment)
        manager = ExperimentManager(self.cfg, Registry(path))
        with patch("arena.experiment.cleanup.teardown", AsyncMock()) as cleanup:
            await manager.clean_slate()
        cleanup.assert_not_called()
        self.assertEqual(Registry(path).load(), [])
