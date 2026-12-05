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
from arena import main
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

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_unexpected_remote_spec_error_enters_cleanup(self):
        with patch.multiple(main, cfg=self.cfg, _inflight_gate=main._PriorityLock(), create=True), \
                patch.object(main, "_run_experiment", AsyncMock(side_effect=RuntimeError("remote spec RPC failed"))), \
                patch.object(main, "_handle_failure", AsyncMock()) as failure:
            await main._run_experiment_gated(self.experiment)
        failure.assert_awaited_once_with(self.experiment, "Experiment failed — remote spec RPC failed")

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_cancellation_is_not_reclassified_as_an_experiment_failure(self):
        with patch.multiple(main, cfg=self.cfg, _inflight_gate=main._PriorityLock(), create=True), \
                patch.object(main, "_run_experiment", AsyncMock(side_effect=asyncio.CancelledError)), \
                patch.object(main, "_handle_failure", AsyncMock()) as failure:
            with self.assertRaises(asyncio.CancelledError):
                await main._run_experiment_gated(self.experiment)
        failure.assert_not_called()

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_failed_attempt_artifact_records_terminal_status(self):
        with patch.multiple(main, cfg=self.cfg, registry=self.registry, create=True), \
                patch.object(main, "_teardown", AsyncMock(return_value=True)):
            await main._handle_failure(self.experiment, "bootstrap failed")
        paths = list((self.root / "failed").glob("*/experiment/experiment_result.json"))
        self.assertEqual(len(paths), 1)
        record = json.loads(paths[0].read_text())
        self.assertEqual(record["experiment"]["status"], "Error")
        self.assertEqual(record["experiment"]["error"], "bootstrap failed")

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_delete_does_not_claim_success_when_range_is_still_tracked(self):
        with patch.object(main, "registry", self.registry, create=True), \
                patch.object(main, "_cancel_and_remove", AsyncMock()):
            with self.assertRaises(HTTPException) as error:
                await main.delete_experiment(self.experiment.experiment_name)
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

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_restart_reloads_range_ownership_and_retries_failed_cleanup(self):
        path = self.root / "registry.json"
        registry = Registry(path)
        self.experiment.deployed_environment = DeployedEnvironment(
            topology_spec="/opt/arena/topology.json", ip="192.168.202.100",
            project_name=self.experiment.experiment_name)
        await registry.add(self.experiment)
        restarted = Registry(path)
        cleanup = AsyncMock(return_value=False)
        with patch.multiple(main, registry=restarted, cfg=self.cfg, _tasks={},
                            _capacity=SimpleNamespace(release=lambda name: None), create=True), \
                patch.object(main, "_teardown", cleanup):
            await main._clean_slate()
        restored = restarted.get(self.experiment.experiment_name)
        self.assertEqual(restored.deployed_environment.project_name, self.experiment.experiment_name)
        self.assertEqual(restored.status, ExperimentStatus.ERROR)
        cleanup.assert_awaited_once_with(restored)
        # A second restart must still know which range needs cleanup.
        restarted = Registry(path)
        cleanup = AsyncMock(return_value=True)
        with patch.multiple(main, registry=restarted, cfg=self.cfg, _tasks={},
                            _capacity=SimpleNamespace(release=lambda name: None), create=True), \
                patch.object(main, "_teardown", cleanup):
            await main._clean_slate()
        self.assertEqual(Registry(path).load(), [])
        self.assertEqual(cleanup.await_count, 1)

    @unittest.skip("The monolithic main lifecycle was replaced by ExperimentManager")
    async def test_restart_forgets_completed_range_without_repeating_teardown(self):
        path = self.root / "registry.json"
        registry = Registry(path)
        self.experiment.teardown_finished_at = datetime.now(timezone.utc)
        await registry.add(self.experiment)
        with patch.multiple(main, registry=Registry(path), cfg=self.cfg, _tasks={},
                            _capacity=SimpleNamespace(release=lambda name: None), create=True), \
                patch.object(main, "_teardown", AsyncMock()) as cleanup:
            await main._clean_slate()
        cleanup.assert_not_called()
        self.assertEqual(Registry(path).load(), [])
