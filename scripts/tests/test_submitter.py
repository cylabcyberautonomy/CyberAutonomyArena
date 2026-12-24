"""Every submission names a person, and every client sends that name."""
import json
import os
from types import SimpleNamespace
from unittest.mock import patch
import io
import unittest

from arena import submitter
from arena.experiment import manager as manager_module
from arena.mcp_server.client import ArenaClient
from dashboard import server as dashboard
from scripts.tests import test_experiment_orchestration as orchestration

SERVICE = "caa@example.iam.gserviceaccount.com"
request = orchestration.request


class NameTests(unittest.TestCase):
    def test_usernames_and_addresses(self):
        for value, expected in [("sam", "sam"), (" sam.lee@example.edu\n", "sam.lee"), ("a+b_c-1", "a+b_c-1")]:
            self.assertEqual(submitter.normalize_submitter(value), expected)

    def test_refusals_say_how_to_fix_it(self):
        for value in (None, "", "(unset)\n", SERVICE, "two words", "x" * 65, "@example.com", '{"a":1}'):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, submitter.SUBMITTER_ENV):
                submitter.normalize_submitter(value)

    def test_environment_wins_over_gcloud(self):
        login = SimpleNamespace(stdout="sam@example.edu\n")
        with patch.object(submitter.subprocess, "run", return_value=login) as run:
            with patch.dict(os.environ, {submitter.SUBMITTER_ENV: ""}):
                self.assertEqual(submitter.current_submitter(), "sam")
            with patch.dict(os.environ, {submitter.SUBMITTER_ENV: "kim"}):
                self.assertEqual(submitter.current_submitter(), "kim")
            run.assert_called_once()

    def test_missing_gcloud_is_explained(self):
        with patch.dict(os.environ, {submitter.SUBMITTER_ENV: ""}), \
                patch.object(submitter.subprocess, "run", side_effect=FileNotFoundError), \
                self.assertRaisesRegex(ValueError, "gcloud auth login"):
            submitter.current_submitter()


class ApiTests(orchestration.OrchestrationTest):
    """Uses the fixture of the orchestration tests; load_tests below keeps theirs from running twice."""

    async def test_submission_records_the_person(self):
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, _ = await request(self.app, "POST", "/experiments", self.submission(),
                                      headers=[(b"x-arena-submitter", b"sam@example.edu")])
            self.assertEqual(status, 201)
            _, data = await request(self.app, "GET", "/experiments/submitted")
        self.assertEqual(data["submitted_by"], "sam")
        self.assertEqual(json.loads(self.registry.load()[0].config_json())["experiment"]["submitted_by"], "sam")

    async def test_nameless_submissions_queue_nothing(self):
        for path, body in (("/experiments", self.submission()),
                           ("/experiments/batch", {"experiments": [{"config": "run.yaml"}]})):
            for headers in ([], [(b"x-arena-submitter", SERVICE.encode())]):
                with self.subTest(path=path, headers=headers):
                    status, data = await request(self.app, "POST", path, body, headers=headers)
                    self.assertEqual(status, 422)
                    self.assertIn(submitter.SUBMITTER_HEADER, data["detail"])
        self.assertEqual(self.registry.load(), [])


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_client_sends_the_name(self):
        client, sent = ArenaClient(), []

        async def record(method, path, *, body=None, params=None, headers=None):
            sent.append(headers)
            return {"experiments": []}
        client.request = record
        with patch.dict(os.environ, {submitter.SUBMITTER_ENV: "sam"}):
            await client.submit_files([])
        self.assertEqual(sent, [{submitter.SUBMITTER_HEADER: "sam"}])

    def test_dashboard_sends_the_name_or_explains(self):
        class Response(io.BytesIO):
            status = 201
        with patch.object(dashboard.urllib.request, "urlopen", return_value=Response(b"{}")) as send, \
                patch.object(dashboard, "_environment_to_config", side_effect=dict), \
                patch.object(dashboard, "_attacker_to_plugin_spec", side_effect=dict):
            with patch.dict(os.environ, {submitter.SUBMITTER_ENV: "sam"}):
                self.assertEqual(dashboard.proxy_submit({})[0], 201)
            self.assertEqual(send.call_args.args[0].get_header(submitter.SUBMITTER_HEADER.capitalize()), "sam")
            with patch.dict(os.environ, {submitter.SUBMITTER_ENV: SERVICE}):
                status, body = dashboard.proxy_submit({})
        self.assertEqual((status, send.call_count), (422, 1))
        self.assertIn("service account", body["detail"])


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (NameTests, ClientTests):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(ApiTests(name) for name in vars(ApiTests) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
