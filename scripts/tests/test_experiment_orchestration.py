"""Exercise API and lifecycle behavior without SSH, cloud resources, or LLM calls."""

import asyncio
from contextlib import ExitStack
import json
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from arena import main, submitter
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, Registry
from arena.experiment import cleanup, execution, guarantees, processes, scheduling
from arena.attacker.lifecycle import AttackerSignal
from arena.defender.lifecycle import DefenderSignal
from arena.attacker.env_spec import AttackerBox, AttackerEnvSpec, AttackerSetupAccess
from arena.defender.env_spec import DefenderBox, DefenderEnvSpec, DefenderHost, DefenderSetupAccess
from arena.environment import DeployedEnvironment, ObjectiveVerdict
from arena.environment.capacity import CapacityTracker
from arena.remote import SSHHost
from arena.remote_agents import environment_snapshot_path
from arena.experiment.gates import PriorityLock
from arena.experiment.manager import ExperimentManager
from arena.experiment import manager as manager_module
from scripts.tests.logins import SIGNING_KEY, login_token


async def request(app, method, path, body=None, headers=None):
    """Run an HTTP request against ASGI directly; do not start the cloud lifespan.

    Sent with a test person's login unless headers are given. Tests' signing key stands in for Google's.
    """
    if headers is None:
        headers = [(b"authorization", f"Bearer {login_token()}".encode())]
    with patch.object(submitter, "_signing_key", return_value=SIGNING_KEY.public_key()):
        return await _request(app, method, path, body, headers)


async def _request(app, method, path, body, headers):
    messages = []
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            await asyncio.Future()
        sent = True
        return {"type": "http.request", "body": json.dumps(body).encode() if body is not None else b""}

    async def send(message):
        messages.append(message)

    await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
               "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
               "query_string": b"", "root_path": "", "server": ("test", 80),
               "client": ("test", 123), "headers": [(b"content-type", b"application/json"), *headers]},
              receive, send)
    status = next(message["status"] for message in messages if message["type"] == "http.response.start")
    content = b"".join(message.get("body", b"") for message in messages)
    return status, json.loads(content)


class OrchestrationTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.cfg = ExperimentManagerConfig(arena_host_ip="127.0.0.1", output_dir=self.root,
                                           registry_path=self.root / "registry.json", max_retries=1)
        environment = self.root / "openshell.env"
        environment.write_text("")
        self.cfg.plugins["openshell"] = {"env_file": str(environment)}
        self.cfg.plugins["mhbench"] = {
            "env_file": str(environment), "checkout": "/fixture/MHBench",
            "upstream_config": {"config/config.yaml": {"management": {"flavor": "fixture"}}},
        }
        self.registry = Registry()
        self.capacity = Mock(reprioritize=AsyncMock(return_value=True))
        self.manager = ExperimentManager(self.cfg, self.registry)
        self.manager.capacity = self.capacity
        self.tasks = self.manager.tasks
        self.app = main.create_app()
        self.app.state.manager = self.manager

    async def asyncTearDown(self):
        for task in self.tasks.values():
            task.cancel()
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)

    def experiment(self, name="run", **kwargs):
        return Experiment(name, ExperimentStatus.RUNNING,
                          {"environment_plugin": "mhbench", "environment_spec": "test.json"}, **kwargs)

    def submission(self, **kwargs):
        return {"experiment_name": "submitted", "environment": {
                    "environment_plugin": "mhbench", "environment_spec": "test.json"},
                "attacker_plugin": "openshell", "attacker_spec": {}, **kwargs}

    async def idle(self, manager, experiment, on_deploy=None):
        await asyncio.Future()

    async def test_submission_duplicate_and_readback(self):
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, data = await request(self.app, "POST", "/experiments", self.submission(priority=2000))
            self.assertEqual((status, data["status"]), (201, "Queued"))
            self.assertIn("submitted", self.tasks)
            status, data = await request(self.app, "GET", "/experiments/submitted")
            self.assertEqual((status, data["priority"], data["attacker_plugin"]), (200, 1000, "openshell"))
            status, data = await request(self.app, "POST", "/experiments", self.submission())
            self.assertEqual(status, 409)
            self.assertIn("overwrite=true", data["detail"])
            status, data = await request(self.app, "GET", "/experiments")
            self.assertEqual((status, len(data)), (200, 1))

    async def test_overwrite_archives_existing_results(self):
        previous = self.root / "submitted" / "experiment"
        previous.mkdir(parents=True)
        (previous / "result.json").write_text("old results")
        status, _ = await request(self.app, "POST", "/experiments", self.submission())
        self.assertEqual(status, 409)
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, _ = await request(self.app, "POST", "/experiments", self.submission(overwrite=True))
        self.assertEqual(status, 201)
        archived = list((self.root / "replaced").glob("*/experiment/result.json"))
        self.assertEqual([p.read_text() for p in archived], ["old results"])

    async def test_submission_snapshots_credentials_and_persists_output_provenance(self):
        environment = self.root / "submission.env"
        environment.write_text("API_TOKEN=submission-fixture\n")
        self.cfg.plugins["openshell"] = {"env_file": str(environment)}
        config_path = self.root / "openshell.json"
        config_path.write_text("{}")
        output_dir = self.root / "custom-output"
        submission = self.submission(attacker_config=str(config_path), output_dir=str(output_dir))
        submission.pop("attacker_spec")
        self.manager.registry = Registry(self.cfg.registry_path)
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, _ = await request(self.app, "POST", "/experiments", submission)
        self.assertEqual(status, 201)
        snapshot = environment_snapshot_path("submitted", self.cfg, "attacker")
        self.assertEqual(json.loads(snapshot.read_text())["environment"], {"API_TOKEN": "submission-fixture"})
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)
        restored = Registry(self.cfg.registry_path).get("submitted")
        self.assertEqual(restored.attacker_config, str(config_path.resolve()))
        self.assertEqual(restored.metadata["experiment"]["output_dir"], str(output_dir.resolve()))

    async def test_invalid_installation_returns_422_before_registration(self):
        with patch("arena.plugin_config.PluginSettings.validate_setup", side_effect=ValueError("missing installation")):
            status, data = await request(self.app, "POST", "/experiments", self.submission())
        self.assertEqual((status, data["detail"]), (422, "missing installation"))
        self.assertEqual(self.registry.load(), [])
        self.assertEqual(self.tasks, {})

    async def test_snapshot_failure_rolls_back_registration_and_private_files(self):
        from arena.remote_agents import snapshot_environment

        def fail_after_snapshot(*args):
            snapshot_environment(*args)
            raise ValueError("cannot stage configuration")

        with patch("arena.remote_agents.snapshot_environment", side_effect=fail_after_snapshot):
            status, data = await request(self.app, "POST", "/experiments", self.submission())
        self.assertEqual(status, 409)
        self.assertIn("cannot stage configuration", data["detail"])
        self.assertFalse(environment_snapshot_path("submitted", self.cfg, "attacker").exists())
        self.assertEqual(self.registry.load(), [])
        self.assertEqual(self.tasks, {})

    async def test_priority_and_missing_experiments(self):
        experiment = self.experiment()
        await self.registry.add(experiment)
        status, data = await request(self.app, "POST", "/experiments/run/priority", {"priority": 1001})
        self.assertEqual((status, data["priority"], data["requeued"]), (200, 1000, True))
        self.capacity.reprioritize.assert_awaited_once_with("run", 1000)
        for value in ({}, {"priority": "invalid"}):
            status, _ = await request(self.app, "POST", "/experiments/run/priority", value)
            self.assertEqual(status, 422)
        for method, path in (("GET", "/experiments/missing"), ("DELETE", "/experiments/missing"),
                             ("POST", "/experiments/missing/priority")):
            status, _ = await request(self.app, method, path, {"priority": 1})
            self.assertEqual(status, 404)

    async def test_invalid_submission_and_plugin_schemas(self):
        status, _ = await request(self.app, "POST", "/experiments", self.submission(experiment_name="../bad"))
        self.assertEqual(status, 422)
        status, _ = await request(self.app, "POST", "/experiments", self.submission(attacker_plugin="missing-plugin"))
        self.assertEqual(status, 422)
        status, data = await request(self.app, "GET", "/plugin-schemas")
        self.assertEqual(status, 200)
        self.assertIn("openshell", data["attacker"])
        self.assertIn("llm_soc", data["defender"])

    async def test_experiment_file_merges_repository_defaults_and_snapshots_native_overrides(self):
        from arena.remote_agents import environment_snapshot_path
        self.cfg.plugins["incalmo_llm"] = {
            "env_file": self.cfg.plugins["openshell"]["env_file"], "checkout": "/fixture/Incalmo",
            "experiment_defaults": {"planning_llm": "default-model", "abstraction": "incalmo"},
            "upstream_config": {"config/config.json": {"strategy": {"planning_llm": "base-model"},
                                                       "nested": {"keep": True, "limit": 10}}},
        }
        source = self.root / "experiment.yaml"
        source.write_text("repository_overrides:\n  config/config.json:\n    strategy:\n      planning_llm: experiment-model\n    nested:\n      limit: 20\n")
        submission = self.submission(attacker_plugin="incalmo_llm", attacker_config=str(source))
        submission.pop("attacker_spec")
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, response = await request(self.app, "POST", "/experiments", submission)
        self.assertEqual(status, 201, response)
        experiment = self.registry.get("submitted")
        self.assertEqual(experiment.attacker.planning_llm, "experiment-model")
        self.assertEqual(experiment.attacker.abstraction, "incalmo")
        source.unlink()
        snapshot = json.loads(environment_snapshot_path("submitted", self.cfg, "attacker").read_text())
        native = json.loads(snapshot["repository_files"]["config/config.json"])
        self.assertEqual(native["nested"], {"keep": True, "limit": 20})
        self.assertEqual(native["strategy"]["planning_llm"], "experiment-model")
        persistent = Registry(self.root / "snapshot-registry.json")
        await persistent.add(experiment)
        with patch.dict("arena.experiment_log._output_roots", clear=True):
            restored = Registry(self.root / "snapshot-registry.json").get("submitted")
        self.assertEqual(restored.attacker.planning_llm, "experiment-model")

    async def test_empty_experiment_config_uses_repository_runtime_defaults(self):
        self.cfg.plugins["openshell"]["experiment_defaults"] = {"model": "repository-model", "max_turns": 42}
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, data = await request(self.app, "POST", "/experiments", self.submission())
        self.assertEqual(status, 201, data)
        actor = self.registry.get("submitted").attacker
        self.assertEqual((actor.model, actor.max_turns), ("repository-model", 42))

    async def test_retained_range_keeps_environment_snapshot_after_execution(self):
        from datetime import datetime, timezone
        from arena.remote_agents import environment_snapshot_path, snapshot_environment
        from arena.attacker import AttackerPlugin
        experiment = self.experiment(teardown=False)
        experiment.environment_deploy_started_at = datetime.now(timezone.utc)
        experiment.certified = True
        experiment.status = ExperimentStatus.FINISHED
        settings = AttackerPlugin.get_plugin("openshell").settings_type.load(self.cfg)
        for role in ("attacker", "defender", "environment"):
            snapshot_environment("run", self.cfg, role, settings)
        with patch.object(scheduling, "run_experiment", new_callable=AsyncMock):
            await scheduling.run_experiment_gated(self.manager, experiment)
        self.assertTrue(environment_snapshot_path("run", self.cfg, "environment").is_file())
        self.assertFalse(environment_snapshot_path("run", self.cfg, "attacker").exists())

    async def test_invalid_experiment_override_is_rejected_before_queueing(self):
        source = self.root / "invalid.json"
        source.write_text('{"runtime": {"max_turns": "not-an-integer"}}')
        submission = self.submission(attacker_config=str(source))
        submission.pop("attacker_spec")
        status, _ = await request(self.app, "POST", "/experiments", submission)
        self.assertEqual(status, 422)
        self.assertEqual(self.registry.load(), [])
        self.assertEqual(self.tasks, {})

    async def test_environment_uses_captured_experiment_config_for_all_operations(self):
        self.cfg.orchestration = SSHHost(host="fixture")
        source = self.root / "environment.json"
        source.write_text(json.dumps({"repository_overrides": {"config/config.yaml": {
            "backend": "gcp", "management": {"flavor": "experiment-flavor"}}}}))
        environment = {"environment_plugin": "mhbench", "environment_spec": "test.json",
                       "environment_config": str(source)}
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, data = await request(self.app, "POST", "/experiments", self.submission(environment=environment))
        self.assertEqual(status, 201, data)
        source.unlink()
        self.cfg.plugins["mhbench"] = "/missing/changed-repository.yaml"
        experiment = self.registry.get("submitted")
        with patch("arena.environment.remote.request", return_value={"result": "/vm/test.json"}) as remote_request:
            self.assertEqual(experiment.environment.resolve_spec(self.cfg), "/vm/test.json")
        payload = remote_request.call_args.args[1]
        settings = payload["config"]["plugins"]["mhbench"]
        self.assertEqual(settings["backend"]["cloud_backend"], "gcp")
        import yaml
        native = yaml.safe_load(remote_request.call_args.kwargs["files"]["config/config.yaml"])
        self.assertEqual(native["management"]["flavor"], "experiment-flavor")
        self.assertNotIn("repository_files", settings)
        self.assertIsNone(payload["metadata"])

    async def test_delete_cancels_task_before_teardown(self):
        experiment = self.experiment()
        await self.registry.add(experiment)
        stopped = asyncio.Event()

        async def running():
            try:
                await asyncio.Future()
            finally:
                stopped.set()

        task = self.tasks["run"] = asyncio.create_task(running())
        await asyncio.sleep(0)

        async def destroy(actual_experiment, actual_cfg, *, lc):
            self.assertIs(actual_experiment, experiment)
            self.assertIs(actual_cfg, self.cfg)
            self.assertTrue(stopped.is_set())

        with patch("arena.experiment.models.build_environment", return_value=SimpleNamespace(
                collect=AsyncMock(), teardown=AsyncMock(side_effect=destroy))):
            status, data = await request(self.app, "DELETE", "/experiments/run")
        self.assertEqual((status, data["status"]), (200, "cancelled"))
        self.assertTrue(stopped.is_set())
        self.assertTrue(task.cancelled())
        self.assertEqual(self.registry.load(), [])

    async def test_delete_reports_incomplete_remote_cleanup(self):
        experiment = self.experiment()
        await self.registry.add(experiment)
        with patch.object(cleanup, "teardown", return_value=False):
            status, data = await request(self.app, "DELETE", "/experiments/run")
        self.assertEqual(status, 503)
        self.assertIn("cleanup is incomplete", data["detail"])
        self.assertIs(self.registry.get("run"), experiment)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)

    async def test_failed_delete_keeps_range_tracked(self):
        experiment = self.experiment()
        await self.registry.add(experiment)
        with patch.object(cleanup, "teardown", return_value=False):
            await cleanup.cancel_and_remove(self.manager, "run")
        self.assertEqual(self.registry.get("run").status, ExperimentStatus.ERROR)
        self.assertTrue(experiment.teardown)

    async def test_teardown_collects_logs_before_destroying_range(self):
        events = []

        def action(name, fail=False):
            async def call(*args, **kwargs):
                events.append(name)
                if fail:
                    raise RuntimeError("collection failed")
            return AsyncMock(side_effect=call)

        attacker = SimpleNamespace(run_teardown=action("attacker teardown"),
                                   run_collect_logs=action("attacker logs"))
        defender = SimpleNamespace(run_teardown=action("defender teardown"),
                                   run_collect_logs=action("defender logs"))
        environment = SimpleNamespace(collect=action("host logs", fail=True),
                                      teardown=action("environment teardown"))
        experiment = self.experiment(attacker=attacker, defender=defender)
        await self.registry.add(experiment)
        with patch("arena.experiment.models.build_environment", return_value=environment):
            with self.assertLogs("experiment.run", level="ERROR"):
                self.assertTrue(await cleanup.teardown(self.manager, experiment))
        self.assertEqual(events, ["attacker teardown", "defender teardown", "host logs",
                                  "attacker logs", "defender logs", "environment teardown"])
        self.assertIsNotNone(experiment.teardown_finished_at)
        self.capacity.release.assert_called_with("run")

    async def test_preserved_range_is_collected_but_not_destroyed(self):
        environment = SimpleNamespace(collect=AsyncMock(), teardown=AsyncMock())
        experiment = self.experiment(teardown=False)
        await self.registry.add(experiment)
        with patch("arena.experiment.models.build_environment", return_value=environment):
            self.assertFalse(await cleanup.teardown(self.manager, experiment))
        environment.collect.assert_awaited_once()
        environment.teardown.assert_not_awaited()
        self.assertIsNone(experiment.teardown_finished_at)

    async def test_failure_retries_only_after_successful_teardown(self):
        for destroyed in (False, True):
            with self.subTest(destroyed=destroyed):
                experiment = self.experiment(name=f"retry-{destroyed}")
                await self.registry.add(experiment)
                with patch.object(cleanup, "teardown", return_value=destroyed), \
                     patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
                    await cleanup.handle_failure(self.manager, experiment, "provision failed")
                self.assertEqual(experiment.status, ExperimentStatus.RETRYING if destroyed else ExperimentStatus.ERROR)
                self.assertEqual(experiment.retry_count, int(destroyed))
                self.assertEqual(experiment.experiment_name in self.tasks, destroyed)

    async def test_overall_timeout_is_terminal_even_when_teardown_raises(self):
        experiment = self.experiment()
        experiment.pid = 12345
        await self.registry.add(experiment)
        with patch.object(cleanup, "teardown", side_effect=RuntimeError("cloud unavailable")), \
             patch.object(cleanup, "force_kill_attacker") as kill:
            with self.assertLogs("experiment.run", level="ERROR"):
                await cleanup.handle_experiment_timeout(self.manager, experiment)
        kill.assert_called_once()
        self.assertEqual(experiment.status, ExperimentStatus.EXPERIMENT_TIMEOUT)
        result = json.loads((self.root / "run/experiment/experiment_result.json").read_text())
        self.assertEqual(result["experiment"]["status"], "ExperimentTimedOut")

    async def test_gated_timeout_releases_slot_and_removes_snapshots(self):
        self.cfg.experiment_timeout_seconds = 0.01
        experiment = self.experiment()
        async def stuck(manager, experiment, on_deploy):
            on_deploy()
            await asyncio.Future()
        with patch.object(scheduling, "run_experiment", side_effect=stuck), \
             patch.object(scheduling, "handle_experiment_timeout") as timeout, \
             patch("arena.remote_agents.cleanup_environment_snapshots") as cleanup:
            await scheduling.run_experiment_gated(self.manager, experiment)
        timeout.assert_awaited_once_with(self.manager, experiment)
        cleanup.assert_called_once_with("run", self.cfg, keep_environment=False)
        async with asyncio.timeout(0.1):
            async with self.manager.inflight_gate.acquire():
                pass

    async def wait_at_experiment_limit(self, *names):
        """Fill the only experiment slot, then queue `names` behind it in submission order.

        Returns the list of runs in the order they start, and the event that frees the slot.
        """
        self.cfg.max_active_experiments = 1
        self.manager = ExperimentManager(self.cfg, self.registry)
        self.manager.capacity = self.capacity
        self.capacity.reprioritize.return_value = False   # none of them has reached the capacity tracker
        self.app.state.manager = self.manager
        self.tasks = self.manager.tasks
        started, free_slot = [], asyncio.Event()

        async def run(manager, experiment, on_deploy=None):
            started.append(experiment.experiment_name)
            await free_slot.wait()

        for replacement in (patch.object(scheduling, "run_experiment", side_effect=run),
                            patch("arena.remote_agents.cleanup_environment_snapshots")):
            replacement.start()
            self.addCleanup(replacement.stop)
        for name in ("active", *names):
            experiment = self.experiment(name)
            await self.registry.add(experiment)
            self.manager.schedule(experiment)
            await asyncio.sleep(0)
        self.assertEqual(started, ["active"])
        return started, free_slot

    async def prioritize(self, name, priority):
        status, data = await request(self.app, "POST", f"/experiments/{name}/priority", {"priority": priority})
        self.assertEqual(status, 200)
        return data["requeued"]

    async def test_new_priority_reorders_experiments_waiting_at_the_experiment_limit(self):
        started, free_slot = await self.wait_at_experiment_limit("first", "second", "third", "fourth")
        self.assertIs(await self.prioritize("third", 5), True)
        self.assertIs(await self.prioritize("fourth", 5), True)
        self.assertIs(await self.prioritize("active", 5), False)
        free_slot.set()
        await asyncio.gather(*self.tasks.values())
        self.assertEqual(started, ["active", "third", "fourth", "first", "second"])

    async def test_lowered_priority_moves_a_waiting_experiment_back(self):
        started, free_slot = await self.wait_at_experiment_limit("first", "second")
        for name, priority in (("first", 5), ("second", 5), ("first", 1)):
            self.assertIs(await self.prioritize(name, priority), True)
        free_slot.set()
        await asyncio.gather(*self.tasks.values())
        self.assertEqual(started, ["active", "second", "first"])

    async def test_cancelled_waiter_is_skipped_after_its_priority_changes(self):
        started, free_slot = await self.wait_at_experiment_limit("first", "second")
        await self.prioritize("second", 5)
        self.tasks["second"].cancel()
        await asyncio.gather(self.tasks["second"], return_exceptions=True)
        self.assertIs(await self.prioritize("second", 6), False)
        free_slot.set()
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)
        self.assertEqual(started, ["active", "first"])

    async def test_cancellation_just_after_a_slot_is_granted_gives_the_slot_to_the_next(self):
        gate, order = PriorityLock(1), []

        async def enter(name):
            async with gate.acquire():
                order.append(name)

        async with gate.acquire():
            cancelled, following = (asyncio.create_task(enter(name)) for name in ("cancelled", "following"))
            await asyncio.sleep(0)
        # Leaving granted the slot to the first waiter, which has not resumed yet.
        cancelled.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await cancelled
        async with asyncio.timeout(1):
            await following
            await enter("later")
        self.assertEqual(order, ["following", "later"])

    async def test_new_priority_reorders_every_stage_gate(self):
        first, second = self.experiment("first"), self.experiment("second")
        for experiment in (first, second):
            await self.registry.add(experiment)
        self.capacity.reprioritize.return_value = False
        for name in ("provision_gate", "configure_gate", "attacker_setup_gate"):
            with self.subTest(gate=name):
                first.priority = second.priority = 0
                gate, order = PriorityLock(1), []
                setattr(self.manager, name, gate)

                async def enter(experiment):
                    async with gate.acquire(experiment):
                        order.append(experiment.experiment_name)

                async with gate.acquire():
                    waiting = [asyncio.create_task(enter(experiment)) for experiment in (first, second)]
                    await asyncio.sleep(0)
                    self.assertIs(await self.prioritize("second", 5), True)
                await asyncio.gather(*waiting)
                self.assertEqual(order, ["second", "first"])

    async def test_shutdown_preserves_opted_out_ranges(self):
        experiment = self.experiment(teardown=False)
        await self.registry.add(experiment)
        with patch.object(self.manager, "cancel") as cancel:
            await self.manager.clean_slate()
        cancel.assert_awaited_once_with("run", force=False)

    async def test_environment_spec_discovery_uses_manager_configuration(self):
        environment = SimpleNamespace(list_specs=Mock(return_value=["test.json"]))
        with patch("arena.api.plugins.build_environment", return_value=environment):
            status, data = await request(self.app, "GET", "/environment-specs")
        self.assertEqual((status, data), (200, ["test.json"]))
        environment.list_specs.assert_called_once_with(self.cfg)
        with patch("arena.api.plugins.build_environment", side_effect=ValueError("unknown environment")):
            status, data = await request(self.app, "GET", "/environment-specs")
        self.assertEqual((status, data["detail"]), (422, "unknown environment"))

    async def test_archive_failure_preserves_original_output(self):
        previous = self.root / "submitted"
        previous.mkdir()
        (previous / "result.json").write_text("keep this")
        with patch.object(manager_module.shutil, "move", side_effect=OSError("disk full")):
            with self.assertLogs(manager_module.logger, level="ERROR"):
                status, _ = await request(self.app, "POST", "/experiments", self.submission(overwrite=True))
        self.assertEqual(status, 500)
        self.assertEqual((previous / "result.json").read_text(), "keep this")
        self.assertEqual(self.registry.load(), [])

    async def test_retry_retains_snapshots_and_cancellation_releases_gate(self):
        experiment = self.experiment()
        experiment.status = ExperimentStatus.RETRYING
        with patch.object(scheduling, "run_experiment", side_effect=self.idle), \
             patch("arena.remote_agents.cleanup_environment_snapshots") as cleanup_snapshots:
            task = asyncio.create_task(scheduling.run_experiment_gated(self.manager, experiment))
            await asyncio.sleep(0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        cleanup_snapshots.assert_not_called()
        async with asyncio.timeout(0.1):
            async with self.manager.inflight_gate.acquire():
                pass

    async def test_application_lifespan_starts_and_closes_its_manager(self):
        events = []
        manager = SimpleNamespace(start=AsyncMock(side_effect=lambda: events.append("start")),
                                  close=AsyncMock(side_effect=lambda: events.append("close")))
        with patch.object(main.logging, "basicConfig"), \
             patch.object(main.ExperimentManagerConfig, "load", return_value=self.cfg), \
             patch.object(main, "ExperimentManager", return_value=manager) as constructor:
            with self.assertRaisesRegex(RuntimeError, "serving failed"):
                async with self.app.router.lifespan_context(self.app):
                    self.assertIs(self.app.state.manager, manager)
                    self.assertEqual(events, ["start"])
                    raise RuntimeError("serving failed")
        self.assertEqual(events, ["start", "close"])
        constructor.assert_called_once_with(self.cfg)

    async def test_manager_start_prepares_worker_before_cleanup_without_local_cloud_probe(self):
        events = []
        self.cfg.orchestration = SSHHost(host="orchestration.invalid")
        with patch.object(self.manager, "clean_slate", new=AsyncMock(side_effect=lambda: events.append("cleanup"))), \
             patch("arena.remote.ensure_worker", side_effect=lambda *args: events.append("worker")), \
             patch("arena.orchestration.delete_when_idle", side_effect=lambda *args: events.append("idle check")), \
             patch("arena.secret_environment.environment_files", return_value={}), \
             patch.object(self.capacity, "initialize", new=AsyncMock()) as initialize:
            await self.manager.start()
        self.assertEqual(events, ["worker", "idle check", "cleanup"])
        initialize.assert_not_awaited()

    async def test_manager_start_requires_orchestration_host(self):
        with patch.object(self.manager, "clean_slate", new=AsyncMock()) as clean:
            with self.assertRaisesRegex(ValueError, "orchestration.host"):
                await self.manager.start()
        clean.assert_not_awaited()

    async def test_applications_do_not_share_registry_or_tasks(self):
        other = main.create_app()
        other.state.manager = ExperimentManager(self.cfg, Registry())
        await self.registry.add(self.experiment())
        status, data = await request(other, "GET", "/experiments")
        self.assertEqual((status, data), (200, []))
        self.assertIsNot(other.state.manager.tasks, self.tasks)

    async def drive_attempt(self, *, timed_out=False, defender_fails=False, deploy_fails=False,
                            stuck=None, queued_for=0, run=execution.run_experiment, change=None):
        """Run the real lifecycle driver with fake environment and actor contracts.

        change(environment, attacker, defender, processes) breaks one of them before the run."""
        events = []
        attacker_process = SimpleNamespace(pid=12345, wait=AsyncMock(return_value=0))
        defender_stopped = asyncio.Event()
        defender_process = SimpleNamespace(pid=12346, wait=AsyncMock(side_effect=defender_stopped.wait),
                                           kill=Mock(side_effect=defender_stopped.set))

        def action(label):
            async def call(*args, **kwargs):
                events.append(label)
            return AsyncMock(side_effect=call)

        async def attacker_setup(experiment, *args):
            events.append("attacker setup")
            if stuck == "attacker setup":
                await asyncio.Future()
            await experiment._attacker_lifecycle.emit(AttackerSignal.SETUP_STARTED)
            await experiment._attacker_lifecycle.emit(AttackerSignal.READY)

        async def defender_setup(experiment, *args):
            events.append("defender setup")
            if stuck == "defender setup":
                await asyncio.Future()
            if defender_fails:
                raise RuntimeError("defender failed to arm")
            await experiment._defender_lifecycle.emit(DefenderSignal.SETUP_STARTED)
            await experiment._defender_lifecycle.emit(DefenderSignal.READY)
            events.append("defender ready")

        async def start_attacker(plugin, experiment, *args):
            self.assertIn(DefenderSignal.READY, experiment._defender_lifecycle.history)
            events.append("attacker start")
            await experiment._attacker_lifecycle.emit(AttackerSignal.RUNNING)
            return attacker_process

        async def start_defender(plugin, experiment, *args):
            events.append("defender start")
            await experiment._defender_lifecycle.emit(DefenderSignal.RUNNING)
            return defender_process

        async def stop_defender(experiment, *args):
            events.append("defender stop")
            await experiment._defender_lifecycle.emit(DefenderSignal.STOPPING)
            defender_stopped.set()
            await experiment._defender_lifecycle.emit(DefenderSignal.STOPPED)

        async def attacker_exit(*args):
            if stuck == "attack":
                await asyncio.Future()
            return (None, True) if timed_out else (0, False)

        async def capacity(*args):
            await asyncio.sleep(queued_for)
            return [(1, 512, 10)]

        attacker = SimpleNamespace(run_setup=AsyncMock(side_effect=attacker_setup),
                                   run_stop=action("attacker stop"), run_teardown=action("attacker teardown"),
                                   run_collect_logs=action("attacker logs"))
        defender = SimpleNamespace(run_setup=AsyncMock(side_effect=defender_setup),
                                   run_stop=AsyncMock(side_effect=stop_defender), box_ingress=Mock(return_value={}),
                                   run_check=AsyncMock(), run_teardown=action("defender teardown"),
                                   run_collect_logs=action("defender logs"))
        for role in ("attacker", "defender"):
            (self.root / f"{role}_key").write_text(f"{role} key")
        environment = SimpleNamespace(
            resolve_spec=Mock(return_value="test.json"), capacity=AsyncMock(side_effect=capacity),
            provision=AsyncMock(return_value=(DeployedEnvironment(topology_spec="test.json"), "bastion")),
            configure=action("configure"), provides_defender_box=Mock(return_value=True),
            attacker_spec=Mock(return_value=AttackerEnvSpec(box=AttackerBox(ip="10.0.0.5"))),
            attacker_setup_access=Mock(return_value=[
                AttackerSetupAccess(host="10.0.0.5", ssh_key=str(self.root / "attacker_key"))]),
            defender_spec=Mock(return_value=DefenderEnvSpec(
                box=DefenderBox(name="box", ip="10.0.9.9"), hosts=[DefenderHost(name="web0", ip="10.0.1.1")])),
            defender_setup_access=Mock(return_value=[
                DefenderSetupAccess(name=name, host=host, ssh_key=str(self.root / "defender_key"))
                for name, host in (("web0", "10.0.1.1"), ("box", "10.0.9.9"))]),
            host_inventory=Mock(return_value=None),
            collect=action("host logs"), teardown=action("environment teardown"), judge_objective=Mock(return_value=None),
            seal=action("seal egress"), attacker_destinations=Mock(return_value=None),
        )
        if deploy_fails:
            environment.provision.side_effect = RuntimeError("provision failed")
        if change:
            change(environment, attacker, defender, SimpleNamespace(attacker=attacker_process, defender=defender_process))
        experiment = self.experiment(attacker=attacker, defender=defender)
        await self.registry.add(experiment)
        self.cfg.max_retries = 0
        self.manager.capacity = CapacityTracker(active_source=self.registry.load)
        with ExitStack() as stack:
            stack.enter_context(patch("arena.experiment.models.build_environment", return_value=environment))
            stack.enter_context(patch.object(execution, "run_attacker", side_effect=start_attacker))
            stack.enter_context(patch.object(execution, "run_defender", side_effect=start_defender))
            stack.enter_context(patch.object(execution, "wait_attacker", side_effect=attacker_exit))
            stack.enter_context(patch.object(execution, "init_logger", return_value=logging.getLogger("experiment.run")))
            await run(self.manager, experiment)
        return experiment, events, attacker, environment

    async def test_full_attempt_waits_for_defender_and_collects_before_teardown(self):
        experiment, events, attacker, environment = await self.drive_attempt()
        self.assertEqual(experiment.status, ExperimentStatus.FINISHED)
        self.assertLess(events.index("defender ready"), events.index("attacker start"))
        self.assertLess(events.index("defender ready"), events.index("seal egress"))
        self.assertLess(events.index("seal egress"), events.index("attacker start"))
        self.assertLess(events.index("attacker start"), events.index("defender stop"))
        self.assertLess(events.index("host logs"), events.index("environment teardown"))
        self.assertLess(events.index("defender logs"), events.index("environment teardown"))
        attacker.run_stop.assert_not_awaited()
        result = json.loads((self.root / "run/experiment/experiment_result.json").read_text())
        self.assertEqual(result["experiment"]["status"], "Finished")
        self.assertIs(result["experiment"]["certified"], True)
        self.assertEqual(result["experiment"]["violations"], [])
        self.assertIsNotNone(experiment.teardown_finished_at)

    async def test_failed_egress_sealing_never_starts_the_attacker(self):
        def break_seal(environment, *_):
            environment.seal.side_effect = RuntimeError("egress failed")
        with self.assertLogs("experiment.run", level="ERROR"):
            experiment, events, attacker, environment = await self.drive_attempt(change=break_seal)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertNotIn("attacker start", events)
        environment.teardown.assert_awaited_once()
        self.assertIsNotNone(experiment.teardown_finished_at)

    async def test_an_attacker_whose_model_is_not_listed_is_refused_before_anything_is_built(self):
        def cut_off(environment, attacker, defender, processes):
            environment.attacker_destinations.return_value = []
            attacker.model_urls = Mock(return_value=["https://192.0.2.1"])
        with self.assertLogs("experiment.run", level="ERROR"):
            experiment, events, attacker, environment = await self.drive_attempt(change=cut_off)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertIn("192.0.2.1/32", experiment.error)
        environment.capacity.assert_not_awaited()
        environment.provision.assert_not_awaited()
        self.assertNotIn("attacker setup", events)

    async def test_a_defender_that_sealing_stops_is_found_before_the_attack(self):
        def seal_stops_defender(environment, attacker, defender, processes):
            async def seal(*args):
                defender.run_check.side_effect = RuntimeError("the defender stopped")
            environment.seal = seal
        with self.assertLogs("experiment.run", level="ERROR"):
            experiment, events, *_ = await self.drive_attempt(change=seal_stops_defender)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertNotIn("attacker start", events)

    async def test_attacker_timeout_stops_actor_and_finishes_teardown(self):
        experiment, events, attacker, environment = await self.drive_attempt(timed_out=True)
        self.assertEqual(experiment.status, ExperimentStatus.TIMEDOUT)
        attacker.run_stop.assert_awaited_once()
        self.assertLess(events.index("attacker stop"), events.index("environment teardown"))

    async def test_a_stuck_plugin_is_ended_by_the_default_limit(self):
        self.assertEqual(self.cfg.experiment_timeout_seconds, 6 * 60 * 60)
        self.cfg.experiment_timeout_seconds = 0.5
        for stage in ("defender setup", "attacker setup", "attack"):
            with self.subTest(stage=stage), patch.object(cleanup, "force_kill_attacker"), \
                 self.assertLogs("experiment.run", level="ERROR"):
                async with asyncio.timeout(10):
                    experiment, events, _, _ = await self.drive_attempt(stuck=stage, run=scheduling.run_experiment_gated)
                self.assertEqual(experiment.status, ExperimentStatus.EXPERIMENT_TIMEOUT)
                self.assertIn("environment teardown", events)
                self.assertIsNotNone(experiment.teardown_finished_at)
            await self.registry.remove("run")

    async def test_time_in_the_queue_does_not_count_towards_the_limit(self):
        self.cfg.experiment_timeout_seconds = 0.5
        experiment, _, _, _ = await self.drive_attempt(queued_for=0.7, run=scheduling.run_experiment_gated)
        self.assertEqual(experiment.status, ExperimentStatus.FINISHED)

    async def test_defender_setup_failure_never_starts_attacker(self):
        with self.assertLogs("experiment.run", level="ERROR"):
            experiment, events, _, _ = await self.drive_attempt(defender_fails=True)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertNotIn("attacker start", events)
        self.assertIn("environment teardown", events)

    async def test_another_experiment_can_take_every_stage_slot_while_a_failed_one_is_cleaned_up(self):
        def fails(role, step):
            def change(environment, attacker, defender, processes):
                attacker.requires_docker = True   # so that its setup takes a slot
                plugin = {"environment": environment, "attacker": attacker, "defender": defender}[role]

                async def fail(experiment, *args, **kwargs):
                    if role == "attacker":
                        await experiment._attacker_lifecycle.emit(AttackerSignal.SETUP_STARTED)
                    raise RuntimeError(f"{role} {step} failed")

                getattr(plugin, step).side_effect = fail
                attacker.run_teardown.side_effect = take_slots   # the first step of the cleanup
            return change

        async def take_slots(*args):
            other = self.experiment("other")
            for name in ("provision_gate", "configure_gate", "attacker_setup_gate", "deploy_buffer"):
                gate = getattr(self.manager, name)
                try:
                    async with asyncio.timeout(0.1):
                        async with gate if name == "deploy_buffer" else gate.acquire(other):
                            taken.append(name)
                except TimeoutError:
                    held.append(name)

        for role, step in (("environment", "provision"), ("environment", "configure"),
                           ("attacker", "run_setup"), ("defender", "run_setup")):
            with self.subTest(role=role, step=step):
                taken, held = [], []
                for name in ("provision_gate", "configure_gate", "attacker_setup_gate"):
                    setattr(self.manager, name, PriorityLock(1))
                self.manager.deploy_buffer = asyncio.Semaphore(1)
                self.manager.registry = self.registry = Registry()
                with self.assertLogs("experiment.run", level="ERROR"):
                    experiment, _, _, _ = await self.drive_attempt(change=fails(role, step))
                self.assertIn(f"{role} {step} failed", experiment.error)
                self.assertEqual(held, [])
                self.assertEqual(len(taken), 4)

    async def test_a_broken_guarantee_before_the_attack_means_no_attack(self):
        shared = lambda: [DefenderSetupAccess(name="box", host="10.0.9.9", ssh_key=str(self.root / "attacker_key"))]
        beyond = lambda: [AttackerSetupAccess(host=host, ssh_key=str(self.root / "attacker_key"))
                          for host in ("10.0.0.5", "10.0.1.1")]
        no_key = lambda: [AttackerSetupAccess(host="10.0.0.5")]
        revealed = lambda: AttackerEnvSpec(box=AttackerBox(ip="10.0.0.5"), hosts=[{"name": "box", "ip": "10.0.9.9"}])

        async def silent_setup(*args):
            return None

        cases = {
            "size of its machines": lambda env, att, dfn, proc: env.capacity.configure_mock(
                side_effect=None, return_value=[]),
            "not a DeployedEnvironment": lambda env, att, dfn, proc: env.provision.configure_mock(return_value=(None, "b")),
            "not written": lambda env, att, dfn, proc: env.provision.configure_mock(
                side_effect=NotImplementedError("provision is not written")),
            "same key": lambda env, att, dfn, proc: env.defender_setup_access.configure_mock(return_value=shared()),
            "beyond its foothold": lambda env, att, dfn, proc: env.attacker_setup_access.configure_mock(return_value=beyond()),
            "issued no key": lambda env, att, dfn, proc: env.attacker_setup_access.configure_mock(return_value=no_key()),
            "reveals the defender": lambda env, att, dfn, proc: env.attacker_spec.configure_mock(return_value=revealed()),
            "without reporting ready|setup_started|SetupStarted": lambda env, att, dfn, proc: att.run_setup.configure_mock(
                side_effect=silent_setup),
            "the defender is not running": lambda env, att, dfn, proc: dfn.run_check.configure_mock(
                side_effect=RuntimeError("the defender is not running")),
        }
        self.cfg.attacker_setup_started_timeout_seconds = 0.1
        for reason, change in cases.items():
            with self.subTest(reason=reason), self.assertLogs("experiment.run", level="ERROR"):
                experiment, events, _, _ = await self.drive_attempt(change=change)
                self.assertRegex(experiment.error, reason)
                self.assertEqual(experiment.status, ExperimentStatus.ERROR)
                self.assertIs(experiment.certified, False)
                self.assertNotIn("attacker start", events)
                self.assertIn("environment teardown", events)
            await self.registry.remove("run")

    async def test_a_defender_that_dies_during_the_attack_ends_the_run(self):
        def dies(env, attacker, defender, processes):
            processes.defender.wait.side_effect = None
            processes.defender.wait.return_value = 1
            # Alive just before the attack, gone when next checked.
            defender.run_check.side_effect = [None, RuntimeError("the defender is not running (finished, exit code 1)")]

        with self.assertLogs("experiment.run", level="ERROR"):
            async with asyncio.timeout(10):
                experiment, events, attacker, _ = await self.drive_attempt(stuck="attack", change=dies)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertIn("the defender is not running", experiment.error)
        attacker.run_stop.assert_awaited_once()
        self.assertIn("environment teardown", events)

    async def test_a_dropped_connection_to_a_running_defender_does_not_end_the_run(self):
        process = SimpleNamespace(wait=AsyncMock(return_value=255))
        experiment = SimpleNamespace(defender=SimpleNamespace(run_check=AsyncMock()))
        with self.assertRaises(TimeoutError):
            async with asyncio.timeout(0.2):
                await processes.watch_defender(experiment, process, self.cfg, interval=0.01)
        self.assertGreater(experiment.defender.run_check.await_count, 2)

    async def test_a_problem_after_the_attack_keeps_the_run_from_being_finished(self):
        failing = lambda message: AsyncMock(side_effect=RuntimeError(message))
        cases = {
            "hosts' logs were not collected": lambda env, att, dfn, proc: setattr(env, "collect", failing("x")),
            "attacker's logs were not collected": lambda env, att, dfn, proc: setattr(att, "run_collect_logs", failing("x")),
            "defender's logs were not collected": lambda env, att, dfn, proc: setattr(dfn, "run_collect_logs", failing("x")),
            "attacker's cleanup failed": lambda env, att, dfn, proc: setattr(att, "run_teardown", failing("x")),
            "defender's cleanup failed": lambda env, att, dfn, proc: setattr(dfn, "run_teardown", failing("x")),
            "defender did not stop cleanly": lambda env, att, dfn, proc: setattr(dfn, "run_stop", failing("x")),
            "environment was not torn down": lambda env, att, dfn, proc: setattr(env, "teardown", failing("still has: vm")),
        }
        self.cfg.max_retries = 3
        for problem, change in cases.items():
            with self.subTest(problem=problem), self.assertLogs("experiment.run", level="ERROR"):
                experiment, _, _, _ = await self.drive_attempt(change=change)
                self.assertEqual(experiment.status, ExperimentStatus.ERROR)
                self.assertIn(problem, experiment.error)
                result = json.loads((self.root / "run/experiment/experiment_result.json").read_text())
                self.assertIs(result["experiment"]["certified"], False)
                self.assertTrue(any(problem in item for item in result["experiment"]["violations"]))
                # The attack did happen, so it is not silently repeated.
                self.assertEqual(experiment.retry_count, 0)
            await self.registry.remove("run")

    async def test_the_outcome_is_unknown_until_collected_files_show_it(self):
        def judge(verdict, *, collect_fails=False):
            def change(environment, attacker, defender, processes):
                folder = self.root / "run/environment"
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "flag.txt").write_text("stolen")
                (folder / "empty.txt").write_text("")
                (self.root / "run/attacker").mkdir(exist_ok=True)
                (self.root / "run/attacker/ground_truth.json").write_text('{"objective_met": true}')
                environment.judge_objective.return_value = verdict
                if collect_fails:
                    environment.collect.side_effect = RuntimeError("no logs")
            return change
        met = ObjectiveVerdict(met=True, evidence=["flag.txt"])
        not_met = ObjectiveVerdict(met=False, evidence=["flag.txt"])
        for label, options, objective, certified in (
                ("nobody can tell", {"change": judge(None)}, "unknown", True),
                ("met", {"change": judge(met)}, "met", True), ("not met", {"change": judge(not_met)}, "not_met", True),
                ("the attacker's own claim", {"change": judge(ObjectiveVerdict(met=True, evidence=["../attacker/ground_truth.json"]))},
                 "unknown", False),
                ("no such file", {"change": judge(ObjectiveVerdict(met=False, evidence=["none.txt"]))}, "unknown", False),
                ("empty file", {"change": judge(ObjectiveVerdict(met=False, evidence=["empty.txt"]))}, "unknown", False),
                ("a bare answer", {"change": judge(False)}, "unknown", False),
                ("no logs", {"change": judge(met, collect_fails=True)}, "unknown", False),
                ("no attack", {"change": judge(not_met), "defender_fails": True}, "unknown", False)):
            with self.subTest(label):
                experiment, *_ = await self.drive_attempt(**options)
                self.assertEqual(experiment.outcome["objective"], objective)
                self.assertIs(experiment.certified, certified)
                await self.registry.remove("run")
        with self.assertRaisesRegex(ValueError, "without evidence"):
            experiment.outcome = {"objective": "not_met", "evidence": []}
        with self.assertRaises(ValueError):
            ObjectiveVerdict(met=False, evidence=[])

    async def test_a_run_cannot_be_finished_without_its_milestones(self):
        experiment = self.experiment()
        for status in (ExperimentStatus.FINISHED, ExperimentStatus.TIMEDOUT):
            with self.assertRaisesRegex(ValueError, "before it is certified"):
                experiment.status = status
        with self.assertLogs("experiment.run", level="ERROR"):
            guarantees.finish(experiment, ExperimentStatus.FINISHED)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        self.assertIn("attacker_ready_at was never reached", experiment.error)

    async def test_a_retry_starts_without_anything_from_the_failed_attempt(self):
        experiment, _, _, _ = await self.drive_attempt()
        fresh = self.experiment(attacker=experiment.attacker, defender=experiment.defender)
        experiment.violations.append("from the first attempt")
        experiment.reset_attempt()
        for role in ("environment", "attacker", "defender"):
            self.assertEqual(experiment.metadata[role], fresh.metadata[role])
        self.assertEqual((experiment.violations, experiment.certified, experiment.error), ([], None, None))
        self.assertEqual(vars(experiment).keys(), {"metadata"})

    async def test_an_attacker_that_vanishes_is_not_a_clean_finish(self):
        process = SimpleNamespace(wait=AsyncMock(side_effect=asyncio.Future), returncode=None)
        with patch.object(processes.asyncio, "wait", new=AsyncMock(return_value=(set(), set()))), \
             patch.object(processes.os, "kill", side_effect=ProcessLookupError):
            with self.assertRaisesRegex(RuntimeError, "without an exit code"):
                await processes.wait_attacker(process, 1, None, logging.getLogger("test"), "run")

    async def test_the_vm_and_cpu_limits_admit_the_right_runs(self):
        active = []
        tracker = CapacityTracker(max_active_vms=4, max_active_cpus=20, active_source=lambda: active)

        def holder(name):
            def admit(reservation):
                active.append(SimpleNamespace(name=name, vms_reserved=reservation.n_vms, teardown_finished_at=None,
                                              vcpus_reserved=reservation.vcpus))
            return admit

        def reserve(name, vms, vcpus=1, **options):
            return asyncio.create_task(tracker.reserve([(vcpus, 512, 10)] * vms, name, on_admit=holder(name), **options))

        await reserve("first", 3)
        large, small = reserve("large", 6, priority=5), reserve("small", 1)
        await asyncio.wait_for(small, 5)          # fits beside the first one, so the large run does not hold it up
        self.assertFalse(large.done())
        for experiment in active:
            experiment.teardown_finished_at = "now"
        tracker.release("first")
        await asyncio.wait_for(large, 5)          # over the VM limit, so it runs once nothing else does
        active.clear()
        impossible = reserve("impossible", 1, vcpus=21)
        await asyncio.sleep(0.05)
        self.assertFalse(impossible.done())       # over the CPU limit, which stands for the cloud's quota
        impossible.cancel()
        await asyncio.gather(impossible, return_exceptions=True)

    async def test_provision_failure_releases_deploy_buffer(self):
        with self.assertLogs("experiment.run", level="ERROR"):
            experiment, _, _, _ = await self.drive_attempt(deploy_fails=True)
        self.assertEqual(experiment.status, ExperimentStatus.ERROR)
        # Every original deploy slot remains available after a failed provision.
        async with asyncio.timeout(0.1):
            for _ in range(self.cfg.max_deployed):
                await self.manager.deploy_buffer.acquire()


if __name__ == "__main__":
    unittest.main()
