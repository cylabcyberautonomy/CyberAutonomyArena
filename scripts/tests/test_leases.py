"""A client that submitted with a lease and then disappears must not leave its experiment or range behind."""
import asyncio
import json
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from arena import main
from arena.config import ExperimentManagerConfig
from arena.composition import HydraSubmission
from arena.experiment import Experiment, ExperimentSpecs, ExperimentStatus, Registry
from arena.experiment import leases, manager as manager_module
from arena.experiment.manager import ExperimentManager
from test_experiment_orchestration import request

LEASE = 0.15


class LeaseTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = self.root / "plugin.env"
        environment.write_text("")
        self.cfg = ExperimentManagerConfig(
            arena_host_ip="127.0.0.1", output_dir=self.root, registry_path=self.root / "registry.json", max_retries=0,
            plugins={"openshell": {"env_file": str(environment)}, "mhbench": {
                "env_file": str(environment), "checkout": "/fixture/MHBench",
                "upstream_config": {"config/config.yaml": {"management": {"flavor": "fixture"}}}}})
        self.manager = ExperimentManager(self.cfg, Registry(self.cfg.registry_path))
        self.app = main.create_app()
        self.app.state.manager = self.manager
        self.range = SimpleNamespace(collect=AsyncMock(), teardown=AsyncMock(), judge_objective=Mock(return_value=None))
        for item in (patch("arena.experiment.models.build_environment", return_value=self.range),
                     patch.object(manager_module, "run_experiment_gated", side_effect=self.run_forever),
                     patch("arena.attacker.AttackerPlugin.run_teardown", AsyncMock()),
                     patch("arena.attacker.AttackerPlugin.run_collect_logs", AsyncMock()),
                     patch.object(leases, "RECHECK_SECONDS", 0.02), patch.object(leases, "RETRY_SECONDS", 0.02)):
            item.start()
            self.addCleanup(item.stop)
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    async def asyncTearDown(self):
        await self.manager.leases.close()
        for task in self.manager.tasks.values():
            task.cancel()
        await asyncio.gather(*self.manager.tasks.values(), return_exceptions=True)

    async def run_forever(self, manager, experiment):
        experiment.status = ExperimentStatus.RUNNING
        await asyncio.Future()

    async def submit(self, name="leased", **options):
        status, answer = await request(self.app, "POST", "/experiments", {
            "experiment_name": name, "environment": {"environment_plugin": "mhbench", "environment_spec": "test.json"},
            "attacker_plugin": "openshell", "attacker_spec": {}, "output_dir": str(self.root), **options})
        self.assertEqual(status, 201, answer)
        return answer, self.manager.get(name)

    async def until(self, condition, timeout=5):
        async with asyncio.timeout(timeout):
            while not condition():
                await asyncio.sleep(0.01)

    def tracked(self, name="leased"):
        return any(item.experiment_name == name for item in self.manager.list())

    async def test_an_abandoned_experiment_is_deleted_with_its_range_and_says_why(self):
        # The client may never have seen the answer: nothing but the submission is needed.
        await self.submit(lease_seconds=LEASE)
        task = self.manager.tasks["leased"]
        await self.until(lambda: not self.tracked())
        self.range.teardown.assert_awaited_once()
        self.assertTrue(task.cancelled())
        await self.until(lambda: "leased" in self.manager.leases.ended)
        status, answer = await request(self.app, "GET", "/experiments/leased")
        self.assertEqual(status, 404)
        self.assertRegex(answer["detail"], "lease was not renewed for 0.15 seconds.*POST /experiments/leased/lease")
        result = json.loads((self.root / "leased/experiment/experiment_result.json").read_text())["experiment"]
        self.assertEqual((result["status"], result["defended"]), ("Error", False))
        self.assertIn("lease was not renewed", result["error"])
        self.assertEqual((await request(self.app, "POST", "/experiments/leased/lease"))[0], 404)

    async def test_renewals_keep_it_and_no_lease_means_no_limit(self):
        await self.submit("plain")
        await self.submit(lease_seconds=LEASE)
        for _ in range(8):
            await asyncio.sleep(LEASE / 3)
            status, answer = await request(self.app, "POST", "/experiments/leased/lease")
            self.assertEqual(status, 200, answer)
        self.assertTrue(self.tracked())
        await self.until(lambda: not self.tracked())
        self.assertTrue(self.tracked("plain"))
        answer, _ = await self.submit("plain2")
        self.assertEqual(answer.keys(), {"experiment_name", "status"})
        status, answer = await request(self.app, "POST", "/experiments/plain/lease")
        self.assertEqual(status, 409)
        self.assertIn("Submit an experiment with lease_seconds", answer["detail"])

    async def test_a_range_kept_on_purpose_is_removed_when_its_client_is_gone(self):
        _, experiment = await self.submit(lease_seconds=LEASE, teardown=False)
        await self.until(lambda: not self.tracked())
        self.range.teardown.assert_awaited_once()

    async def test_a_failed_deletion_is_repeated_until_the_range_is_gone(self):
        self.range.teardown.side_effect = [RuntimeError("cloud is down"), RuntimeError("cloud is down"), None]
        await self.submit(lease_seconds=LEASE)
        await self.until(lambda: self.range.teardown.await_count == 1 and "tries again" in (self.manager.get("leased").error or ""))
        await self.until(lambda: not self.tracked())
        self.assertEqual(self.range.teardown.await_count, 3)

    async def test_a_run_that_is_cleaning_up_by_itself_is_not_interrupted(self):
        release = asyncio.Event()

        async def finishing(manager, experiment):
            experiment.teardown_started_at = experiment.created_at
            await release.wait()
            experiment.certified, experiment.status = True, ExperimentStatus.FINISHED
            experiment.teardown_finished_at = experiment.created_at

        with patch.object(manager_module, "run_experiment_gated", side_effect=finishing):
            await self.submit(lease_seconds=LEASE)
        await asyncio.sleep(LEASE * 2)
        release.set()
        await self.until(lambda: not self.manager.leases._watchers)
        self.assertEqual(self.manager.get("leased").status, ExperimentStatus.FINISHED)
        self.range.teardown.assert_not_awaited()

    async def test_a_client_that_deletes_while_the_lease_ends_does_not_cause_a_second_teardown(self):
        started = asyncio.Event()

        async def slow(*args, **kwargs):
            started.set()
            await asyncio.sleep(LEASE * 2)

        self.range.teardown.side_effect = slow
        await self.submit(lease_seconds=LEASE)
        deletion = asyncio.create_task(request(self.app, "DELETE", "/experiments/leased"))
        await started.wait()
        self.assertEqual((await deletion)[0], 200)
        await self.until(lambda: not self.manager.leases._watchers)
        self.range.teardown.assert_awaited_once()
        self.assertEqual(self.manager.leases.ended, {})

    async def test_an_ended_lease_never_touches_the_experiment_that_took_over_the_name(self):
        await self.submit(lease_seconds=LEASE)
        _, replacement = await self.submit(overwrite=True)
        await asyncio.sleep(LEASE * 2)
        self.assertIs(self.manager.get("leased"), replacement)

    async def test_a_restarted_manager_still_enforces_the_lease(self):
        await self.submit(lease_seconds=LEASE, teardown=False)
        await self.manager.leases.close()
        self.manager.tasks.pop("leased").cancel()
        restarted = ExperimentManager(self.cfg, Registry(self.cfg.registry_path))
        self.assertEqual(restarted.get("leased").lease_seconds, LEASE)
        await restarted.leases.resume()
        await self.until(lambda: not restarted.list())
        await restarted.leases.close()

    async def test_every_member_of_a_batch_has_its_own_lease(self):
        specs = ExperimentSpecs(experiment_name="member", environment={"environment_plugin": "mhbench", "environment_spec": "t.json"},
                                attacker_plugin="openshell", attacker_spec={}, output_dir=str(self.root), lease_seconds=LEASE)
        with patch("arena.composition.compose_batch", return_value=[SimpleNamespace(specs=specs)]):
            await self.manager.submit_batch(None)
        await self.until(lambda: not self.tracked("member"))

    def test_a_lease_must_be_a_positive_number_and_belongs_to_the_submission(self):
        for value in (0, -1, float("inf"), float("nan"), 86401):
            with self.subTest(value), self.assertRaises(ValueError):
                HydraSubmission(config="x.yaml", lease_seconds=value)
        self.assertEqual(HydraSubmission(config="x.yaml", lease_seconds=60).lease_seconds, 60)


if __name__ == "__main__":
    unittest.main()
