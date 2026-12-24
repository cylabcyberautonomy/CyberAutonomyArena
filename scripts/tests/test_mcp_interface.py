"""Check matrix planning, manager validation, and real in-memory MCP tool calls."""
import asyncio
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from pydantic import ValidationError

from arena.composition import HydraSubmission
from arena.mcp_server.batch import ExperimentBatch
from arena.mcp_server.client import ArenaClient, ManagerError, ManagerUnavailable

try:
    from mcp import Client
except ImportError:
    Client = None


def example_batch(**changes):
    return {"name_prefix": "study", "environments": [{"label": "small", "spec": "environments/small.json"}],
            "attackers": [{"label": "shell", "plugin": "openshell", "config": {}}], **changes}


class BatchTest(unittest.TestCase):
    def test_full_matrix_and_stable_unique_names(self):
        batch = ExperimentBatch.model_validate(example_batch(
            environments=[{"label": "a", "spec": "a.json"}, {"label": "b", "spec": "b.json"}],
            attackers=[{"label": "shell-a", "plugin": "openshell"}, {"label": "shell-b", "plugin": "openshell"}],
            defenders=[None, {"label": "canary", "plugin": "canary"}], repeats=3))
        experiments = batch.expand()
        self.assertEqual(len(experiments), 24)
        self.assertEqual(len({e["experiment_name"] for e in experiments}), 24)
        self.assertEqual(experiments, batch.expand())
        self.assertEqual({e["trial"] for e in experiments}, {0, 1, 2})
        self.assertTrue(all(not e["overwrite"] for e in experiments))

    def test_bad_axes_and_unknown_fields_are_rejected(self):
        for changes in ({"repeats": 0}, {"repeats": True}, {"repeats": 1001}, {"environments": []},
                        {"defenders": []}, {"name_prefix": "../unsafe"}, {"overwrite": True},
                        {"attackers": [{"label": "x", "plugin": "openshell", "config": {"type": "other"}}]},
                        {"defenders": [None, {"label": "nodef", "plugin": "canary"}]},
                        {"attackers": [{"label": "x", "plugin": "openshell"}, {"label": "x", "plugin": "openshell"}]}):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                ExperimentBatch.model_validate(example_batch(**changes))

    def test_matrix_limit_checked_before_expansion(self):
        with self.assertRaisesRegex(ValidationError, "at most 1000"):
            ExperimentBatch.model_validate(example_batch(repeats=501, defenders=[None, {"label": "d", "plugin": "canary"}]))


def setUpModule():
    """Submit with a test login instead of this machine's gcloud login."""
    from scripts.tests.logins import login_token
    login = patch("arena.mcp_server.client.login_header",
                  side_effect=lambda url: {"Authorization": f"Bearer {login_token()}"})
    login.start()
    unittest.addModuleCleanup(login.stop)


class SubmissionTest(unittest.IsolatedAsyncioTestCase):
    async def test_connection_failure_is_uncertain_and_stops_remaining_writes(self):
        client = ArenaClient()
        batch = ExperimentBatch.model_validate(example_batch(repeats=3))
        client.plan = AsyncMock(return_value={"count": 3, "conflicts": [], "experiments": batch.expand()})
        client.request = AsyncMock(side_effect=[{"status": "Queued"}, ManagerUnavailable("disconnected")])
        result = await client.submit(batch)
        self.assertEqual([e["outcome"] for e in result["outcomes"]], ["submitted", "unknown", "not_attempted"])
        self.assertEqual(client.request.await_count, 2)

    async def test_manager_rejection_is_reported_per_experiment(self):
        client = ArenaClient()
        batch = ExperimentBatch.model_validate(example_batch(repeats=2))
        client.plan = AsyncMock(return_value={"count": 2, "conflicts": [], "experiments": batch.expand()})
        client.request = AsyncMock(side_effect=[ManagerError(409, "already exists on disk"), {"status": "Queued"}])
        result = await client.submit(batch)
        self.assertEqual(result["counts"], {"submitted": 1, "rejected": 1, "unknown": 0, "not_attempted": 0})

    async def test_known_conflicts_never_send_submissions(self):
        client = ArenaClient()
        client.plan = AsyncMock(return_value={"conflicts": ["existing"]})
        client.request = AsyncMock()
        with self.assertRaisesRegex(ValueError, "already exist"):
            await client.submit(ExperimentBatch.model_validate(example_batch()))
        client.request.assert_not_awaited()

    async def test_server_error_halts_batch_as_uncertain(self):
        client = ArenaClient()
        batch = ExperimentBatch.model_validate(example_batch(repeats=2))
        client.plan = AsyncMock(return_value={"count": 2, "conflicts": [], "experiments": batch.expand()})
        client.request = AsyncMock(side_effect=ManagerError(500, "internal error"))
        result = await client.submit(batch)
        self.assertEqual([e["outcome"] for e in result["outcomes"]], ["unknown", "not_attempted"])
        client.request.assert_awaited_once()

    async def test_file_batch_server_error_is_uncertain_but_rejection_is_not(self):
        client = ArenaClient()
        files = [HydraSubmission(config="run.yaml")]
        for status, expected in ((500, ManagerUnavailable), (409, ManagerError)):
            client.request = AsyncMock(side_effect=ManagerError(status, "failed"))
            with self.subTest(status=status), self.assertRaises(expected):
                await client.submit_files(files)
            client.request.assert_awaited_once()

    def test_invalid_manager_urls(self):
        for url in ("file:///tmp/state", "http://host?query=1", "http://host#fragment"):
            with self.assertRaises(ValueError):
                ArenaClient(url)


@unittest.skipIf(Client is None, "Install the mcp extra to run protocol tests")
class StdioTest(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_subprocess_advertises_tools_without_starting_manager(self):
        from mcp import StdioServerParameters
        root = Path(__file__).resolve().parents[2]
        params = StdioServerParameters(command=sys.executable, args=["-m", "arena.mcp_server"],
                                       cwd=root, env={"ARENA_API_URL": "http://127.0.0.1:1"})
        async with asyncio.timeout(15):
            async with Client(params) as client:
                result = await client.list_tools()
                self.assertIn("arena_submit", {tool.name for tool in result.tools})


@unittest.skipIf(Client is None, "Install the mcp extra to run protocol tests")
class ProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from arena.config import ExperimentManagerConfig
        from arena.experiment import Registry
        from arena.experiment.manager import ExperimentManager
        from arena.main import create_app
        from arena.mcp_server.server import create_server
        from scripts.tests.test_experiment_orchestration import request

        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        (root / ".env").write_text("")
        example = Path(__file__).resolve().parents[2] / "arena/environment/plugins/mhbench/example_config.json"
        native = root / "mhbench.json"
        native.write_text(json.dumps(json.loads(example.read_text())["config"]))
        self.manager = ExperimentManager(ExperimentManagerConfig(
            arena_host_ip="127.0.0.1", output_dir=root / "output", registry_path=root / "registry.json",
            plugins={"mhbench": {"checkout": str(root), "env_file": str(root / ".env"),
                                 "config_files": {"config/config.yaml": str(native)}},
                     "openshell": {"env_file": str(root / ".env")}}), Registry())
        self.manager.schedule = Mock()
        app = create_app()
        app.state.manager = self.manager

        class LocalClient(ArenaClient):
            async def request(inner, method, path, *, body=None, params=None, headers=None):
                status, data = await request(app, method, path, body, headers=[
                    (name.lower().encode(), value.encode()) for name, value in (headers or {}).items()])
                if status >= 400:
                    raise ManagerError(status, data)
                return data

        self.http = LocalClient()
        self.server = create_server(self.http)

    async def raw_call(self, name, arguments=None):
        async with Client(self.server) as client:
            return await client.call_tool(name, arguments or {})

    async def call(self, name, arguments=None):
        result = await self.raw_call(name, arguments)
        self.assertFalse(result.is_error, result.content)
        return result.structured_content

    async def test_protocol_tool_schemas_and_mutation_hints(self):
        async with Client(self.server) as client:
            result = await client.list_tools()
        tools = {tool.name: tool for tool in result.tools}
        self.assertEqual(len(tools), 10)
        self.assertTrue(tools["arena_plan"].annotations.read_only_hint)
        self.assertFalse(tools["arena_submit"].annotations.read_only_hint)
        self.assertTrue(tools["arena_validate_files"].annotations.read_only_hint)
        self.assertFalse(tools["arena_submit_files"].annotations.read_only_hint)
        self.assertIn("overrides", json.dumps(tools["arena_submit_files"].input_schema))
        self.assertTrue(tools["arena_cancel"].annotations.destructive_hint)
        self.assertIn("batch", tools["arena_submit"].input_schema["properties"])

    async def test_discovery_includes_machine_schemas_and_available_specs(self):
        result = await self.call("arena_plugins")
        self.assertIn("openshell", result["attacker"])
        self.assertIn("model", result["attacker"]["openshell"]["properties"])
        self.assertIn("mhbench", result["environment"])
        environment = Mock(list_specs=Mock(return_value=["environments/small.json"]))
        with patch("arena.api.plugins.build_environment", return_value=environment):
            result = await self.call("arena_environment_specs")
        self.assertEqual(result["specs"], ["environments/small.json"])
        self.manager.schedule.assert_not_called()

    async def test_plan_validates_all_specs_without_scheduling(self):
        result = await self.call("arena_plan", {"batch": example_batch(repeats=2)})
        self.assertEqual(result["count"], 2)
        self.assertEqual(self.manager.list(), [])
        self.manager.schedule.assert_not_called()

    async def test_invalid_config_prevents_entire_batch_submission(self):
        batch = example_batch(attackers=[{"label": "ok", "plugin": "openshell"},
                                        {"label": "bad", "plugin": "does-not-exist"}])
        result = await self.raw_call("arena_submit", {"batch": batch})
        self.assertTrue(result.is_error)
        self.assertEqual(self.manager.list(), [])
        self.manager.schedule.assert_not_called()

    async def test_plan_applies_submission_checks_and_names_the_bad_experiment(self):
        """Planning must not approve a matrix that submission would reject."""
        unknown = example_batch(attackers=[{"label": "ok", "plugin": "openshell"},
                                           {"label": "typo", "plugin": "openshell", "config": {"modle": "x"}}])
        result = await self.raw_call("arena_plan", {"batch": unknown})
        self.assertTrue(result.is_error)
        self.assertIn("modle", result.content[0].text)
        self.assertIn("'index': 1", result.content[0].text)
        self.manager.cfg.plugins["openshell"] = {}
        result = await self.raw_call("arena_plan", {"batch": example_batch()})
        self.assertTrue(result.is_error)
        self.assertIn("env_file", result.content[0].text)
        self.assertEqual(self.manager.list(), [])

    async def test_validation_route_serves_matrices_and_experiment_files(self):
        with self.assertRaises(ManagerError) as missing:
            await self.http.request("POST", "/experiments/validate", body={"config": "/missing/experiment.yaml"})
        self.assertIn("Cannot read experiment composition", str(missing.exception))
        experiments = ExperimentBatch.model_validate(example_batch()).expand()
        self.assertEqual(await self.http.request("POST", "/experiments/validate", body=experiments),
                         {"valid": True, "count": 1})

    def use_example_files(self):
        """Point the manager at private copies of the shipped configs; return their experiment YAML."""
        from scripts.tests.test_batch_submission import fixture_config
        root = Path(self.temporary.name) / "files"
        root.mkdir()
        environment = patch.dict("os.environ", {"GOOGLE_CLOUD_PROJECT": "mcp-test-project"})
        environment.start()
        self.addCleanup(environment.stop)
        self.manager.cfg = fixture_config(root)
        return str(root / "preset.yaml")

    async def test_files_preview_with_overrides_then_submit_as_one_batch(self):
        path = self.use_example_files()
        model = "attacker.config.strategy.planning_llm=mcp-override-model"
        files = {"experiments": [
            {"config": path, "overrides": ["experiment.experiment_name=first"]},
            {"config": path, "overrides": ["experiment.experiment_name=second", model]}]}
        preview = await self.call("arena_validate_files", files)
        self.assertEqual((preview["count"], preview["conflicts"]), (2, []))
        self.assertEqual(preview["experiments"][1]["config"]["attacker"]["config"]["strategy"]["planning_llm"],
                         "mcp-override-model")
        self.assertNotIn("batch-fixture-key", json.dumps(preview))
        self.assertEqual(self.manager.list(), [])
        self.manager.schedule.assert_not_called()

        result = await self.call("arena_submit_files", files)
        self.assertEqual([e["experiment_name"] for e in result["experiments"]], ["first", "second"])
        self.assertEqual(self.manager.schedule.call_count, 2)
        self.assertEqual((await self.call("arena_validate_files", files))["conflicts"], ["first", "second"])
        self.assertTrue((await self.raw_call("arena_submit_files", files)).is_error)
        self.assertEqual(self.manager.schedule.call_count, 2)

    async def test_one_bad_file_queues_nothing(self):
        path = self.use_example_files()
        good = {"config": path, "overrides": ["experiment.experiment_name=good"]}
        for experiments in ([good, {"config": "/missing/experiment.yaml"}], [good, good], []):
            with self.subTest(experiments=experiments):
                result = await self.raw_call("arena_submit_files", {"experiments": experiments})
                self.assertTrue(result.is_error)
                self.assertEqual(self.manager.list(), [])
        self.manager.schedule.assert_not_called()

    async def test_submit_status_and_conflicting_resubmission(self):
        result = await self.call("arena_submit", {"batch": example_batch(repeats=2)})
        self.assertEqual(result["counts"]["submitted"], 2)
        self.assertEqual(self.manager.schedule.call_count, 2)
        listed = await self.call("arena_experiments", {"name_prefix": "study"})
        self.assertEqual(len(listed["experiments"]), 2)
        name = result["outcomes"][0]["experiment_name"]
        found = await self.call("arena_experiment", {"experiment_name": name})
        self.assertEqual(found["status"], "Queued")
        result = await self.raw_call("arena_submit", {"batch": example_batch(repeats=2)})
        self.assertTrue(result.is_error)
        self.assertEqual(self.manager.schedule.call_count, 2)

    async def test_explicit_cancel_and_priority_use_manager(self):
        result = await self.call("arena_submit", {"batch": example_batch()})
        name = result["outcomes"][0]["experiment_name"]
        with patch.object(self.manager, "set_priority", return_value=True) as priority:
            await self.call("arena_set_priority", {"experiment_name": name, "priority": 7})
        priority.assert_awaited_once_with(name, 7)
        with patch.object(self.manager, "cancel", side_effect=self.manager.registry.remove) as cancel:
            await self.call("arena_cancel", {"experiment_name": name})
        cancel.assert_awaited_once_with(name)

    async def test_bad_tool_input_is_a_protocol_error_without_side_effects(self):
        result = await self.raw_call("arena_submit", {"batch": example_batch(repeats=0)})
        self.assertTrue(result.is_error)
        self.manager.schedule.assert_not_called()
