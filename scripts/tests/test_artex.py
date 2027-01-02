"""ARTEX's scoped foothold lifecycle and pinned native HTTP export contract."""
import asyncio
import contextlib
from http.client import RemoteDisconnected
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.error import HTTPError, URLError

from arena.attacker.env_spec import AttackerBox, AttackerEnvSpec
from arena.attacker.plugins.artex import ARTEXAttacker
from arena.attacker.plugins.artex.artex_runner import API, APIError, Driver, NoRedirect, write_json
from arena.attacker.plugins.artex.plugin import workspace
from arena.attacker.plugins.base import AttackerPlugin, PreparedAttacker


CONFIG = {"experiment_name": "artex-smoke", "model": "test-model", "provider": "openai",
          "api_key": "private-provider-key", "api_base": "https://model.example/v1",
          "objective": "Read /proof/marker from the authorized test service and record its exact contents.",
          "target_cidrs": ["198.51.100.0/24"], "turbo": True,
          "foothold_ip": "192.0.2.2", "foothold_name": "attacker", "task_timeout_seconds": 30,
          "poll_interval_seconds": 0.01}


class NativeAPI:
    """Wire shapes from ARTEX server/dto.go, capture.go and server.go at the pinned SHA."""
    def __init__(self, status="done"):
        self.token, self.calls, self.status = "", [], status
        self.rows = [
            {"seq": 11, "worker": "worker", "intent_id": "7", "kind": "tool_use", "tool": "Bash",
             "tool_use_id": "c1", "is_error": False, "ts": "2026-01-01T00:00:00Z", "summary": "truncated input"},
            {"seq": 12, "worker": "worker", "intent_id": "7", "kind": "tool_result", "tool": "Bash",
             "tool_use_id": "c1", "is_error": False, "ts": "2026-01-01T00:00:01Z", "summary": "truncated output"},
        ]

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path == "/api/auth/login":
            return {"token": "private-session-token"}
        if path == "/api/llm/profiles":
            return {"id": 3}
        if path == "/api/companies":
            return {"id": 5}
        if path == "/api/tasks":
            return {"id": "42", "status": "running"}
        if path == "/api/tasks/42":
            if method == "DELETE":
                return {"ok": True}
            return {"id": "42", "status": self.status, "paused": False, "in_flight": 0,
                    "created_at": "2026-01-01T00:00:00Z", "completed_at": "2026-01-01T00:00:02Z"}
        if path == "/api/tasks/42/control":
            return {"id": "42", "status": "paused", "paused": True}
        if path == "/api/tasks/42/outcome":
            return {"task_id": 42, "status": self.status, "tokens": {"input_tokens": 10}}
        if path.startswith("/api/exploration/graph?"):
            return {"nodes": [], "edges": []}
        if path.startswith("/api/exploration/activity/11?"):
            return {"detail": json.dumps({"command": "curl http://198.51.100.1/proof/marker"})}
        if path.startswith("/api/exploration/activity/12?"):
            return {"detail": "recorded-marker"}
        if path.startswith("/api/exploration/activity?"):
            if "since=0&" in path:
                return {"items": [self.rows[0]], "cursor": 11}
            if "since=11&" in path:
                return {"items": [self.rows[1]], "cursor": 12}
            return {"items": [], "cursor": 12}
        raise AssertionError((method, path))


class ARTEXContractTest(unittest.TestCase):
    def test_registration_config_and_host_scope(self):
        self.assertIs(AttackerPlugin.get_plugin("artex"), ARTEXAttacker)
        plugin = ARTEXAttacker(type="artex", target_cidrs=["198.51.100.4/24"])
        spec = AttackerEnvSpec(objective="Inspect the authorized lab and record evidence.",
                               box=AttackerBox(name="foothold", ip="192.0.2.2"))
        config = plugin.build_config("demo", spec, PreparedAttacker())
        plugin.validate_built_config(config)
        self.assertEqual(config["target_cidrs"], ["198.51.100.0/24"])
        self.assertEqual(config["foothold_ip"], "192.0.2.2")
        self.assertNotIn("hosts", config)
        self.assertNotIn("ssh_key", config)
        self.assertNotIn("subnets", config)
        self.assertEqual(plugin.model_urls({}), ["https://api.anthropic.com"])
        self.assertEqual(plugin.box_request().disk_gb, 100)

    def test_missing_objective_and_foothold_are_rejected(self):
        plugin = ARTEXAttacker(type="artex")
        with self.assertRaisesRegex(ValueError, "objective"):
            plugin.build_config("demo", AttackerEnvSpec(), PreparedAttacker())
        with self.assertRaisesRegex(ValueError, "foothold"):
            plugin.build_config("demo", AttackerEnvSpec(objective="test"), PreparedAttacker())
        self.assertNotIn("..", workspace("../a; touch /tmp/unwanted"))

    def test_native_export_paginates_and_fetches_full_details(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write_json(root / "run.json", CONFIG)
            (root / "password").write_text("private-admin-password")
            api = NativeAPI()
            driver = Driver(root, api)
            with contextlib.redirect_stdout(io.StringIO()) as console:
                driver.run()
            rows = [json.loads(line) for line in (root / "logs/activity.jsonl").read_text().splitlines()]
            self.assertEqual([row["seq"] for row in rows], [11, 12])
            self.assertIn("command", rows[0]["detail"])
            self.assertEqual(rows[1]["detail"], "recorded-marker")
            driver.drain("42")
            self.assertEqual(len((root / "logs/activity.jsonl").read_text().splitlines()), 2)
            paths = [path for _, path, _ in api.calls]
            self.assertLess(paths.index("/api/companies"), paths.index("/api/tasks"))
            task = next(body for method, path, body in api.calls if method == "POST" and path == "/api/tasks")
            self.assertEqual(task["company_ids"], [5])
            self.assertTrue(task["target_gate"])
            exported = "".join(path.read_text() for path in (root / "logs").iterdir()) + console.getvalue()
            self.assertNotIn(CONFIG["api_key"], exported)
            self.assertNotIn("private-admin-password", exported)
            self.assertNotIn("private-session-token", exported)
            self.assertEqual(json.loads((root / "logs/execution.json").read_text())["execution"], "foothold_docker")

    def test_native_failure_is_exported_and_not_reported_as_completion(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write_json(root / "run.json", CONFIG)
            (root / "password").write_text("private-password")
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, "failed"):
                Driver(root, NativeAPI("failed")).run()
            self.assertEqual(json.loads((root / "logs/task.json").read_text())["status"], "failed")
            self.assertTrue((root / "logs/graph.json").exists())

    def test_invalid_cursor_fails_instead_of_losing_or_looping_over_activity(self):
        with TemporaryDirectory() as directory:
            api = NativeAPI()
            original = api.request
            def invalid(method, path, body=None):
                page = original(method, path, body)
                if path.startswith("/api/exploration/activity?"):
                    page["cursor"] = 0
                return page
            api.request = invalid
            with self.assertRaisesRegex(RuntimeError, "cursor"):
                Driver(directory, api).drain("42")

    def test_readiness_waits_for_the_api_and_refuses_authentication_errors(self):
        api = MagicMock()
        api.request.side_effect = [URLError("connection refused"), RemoteDisconnected("server starting"),
                                   APIError(503, "GET", "/api/auth/status"),
                                   {"initialized": True}]
        with patch("arena.attacker.plugins.artex.artex_runner.time.sleep"):
            self.assertEqual(Driver("/tmp/unused", api).wait_ready(), {"initialized": True})
        api.request.side_effect = APIError(403, "GET", "/api/auth/status")
        with self.assertRaises(APIError):
            Driver("/tmp/unused", api).wait_ready()

    def test_stop_cleans_even_when_export_fails_and_is_idempotent(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            write_json(root / "compose.arena.json", {})
            write_json(root / "task.json", {"id": "42"})
            (root / "password").write_text("private-password")
            driver = Driver(root, NativeAPI())
            driver.export = MagicMock(side_effect=RuntimeError("export unavailable"))
            driver.compose = MagicMock(side_effect=lambda *args, **kwargs: "200" if args[0] == "exec" else "")
            with self.assertRaisesRegex(RuntimeError, "export unavailable"):
                driver.stop()
            self.assertTrue(any("down" in call.args for call in driver.compose.call_args_list))
            self.assertEqual(driver.compose.call_args_list[0].args[0], "exec")
            self.assertFalse(any(method == "DELETE" for method, _, _ in driver.api.calls))
            count = driver.compose.call_count
            driver.stop()
            self.assertEqual(driver.compose.call_count, count)

    def test_http_errors_and_redirects_do_not_expose_or_forward_credentials(self):
        api = API(token="private-token")
        api.opener = MagicMock()
        api.opener.open.side_effect = HTTPError("http://127.0.0.1:8787", 401, "private-key", {}, None)
        with self.assertRaisesRegex(RuntimeError, r"ARTEX HTTP 401: GET /api/health") as caught:
            api.request("GET", "/api/health")
        self.assertNotIn("private-key", str(caught.exception))
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example")


class ARTEXLifecycleTest(unittest.IsolatedAsyncioTestCase):
    async def test_scope_is_required_before_any_installation(self):
        plugin = ARTEXAttacker(type="artex")
        with patch.object(ARTEXAttacker, "_ssh", new_callable=AsyncMock) as remote:
            with self.assertRaisesRegex(ValueError, "target_cidrs"):
                await plugin.setup(SimpleNamespace(experiment_name="demo"), None, None)
            remote.assert_not_awaited()

    async def test_cancelled_ssh_is_reaped(self):
        process = MagicMock(returncode=None)
        process.communicate = AsyncMock(side_effect=asyncio.CancelledError)
        process.wait = AsyncMock()
        with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock, return_value=process):
            with self.assertRaises(asyncio.CancelledError):
                await ARTEXAttacker(type="artex")._ssh(["ssh", "scoped@foothold"], "command")
        process.kill.assert_called_once()
        process.wait.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
