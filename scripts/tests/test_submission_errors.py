"""A rejected submission must tell the submitter what is wrong and how to fix it."""
import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from arena import submitter
from arena.defender import DefenderPlugin
from arena.experiment import ExperimentSpecs
from arena.main import create_app
from scripts.tests.logins import SIGNING_KEY, login_token
from test_lifecycle_hooks import plugin_bases


def post(path, body):
    """Send one JSON request, with a test login, through the application and return its status and decoded body."""
    app = create_app()
    app.state.manager = SimpleNamespace(cfg=None)
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(body).encode()}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": path, "raw_path": path.encode(), "query_string": b"",
             "headers": [(b"content-type", b"application/json"),
                         (b"authorization", f"Bearer {login_token()}".encode())], "http_version": "1.1", "scheme": "http",
             "server": ("test", 80), "client": ("test", 1), "root_path": ""}
    with patch.object(submitter, "_signing_key", return_value=SIGNING_KEY.public_key()):
        asyncio.run(app(scope, receive, send))
    return sent[0]["status"], json.loads(b"".join(message.get("body", b"") for message in sent))


class SubmissionErrorsTest(unittest.TestCase):
    def setUp(self):
        for registry in (DefenderPlugin._registry, DefenderPlugin._refused):
            patcher = patch.dict(registry)
            patcher.start()
            self.addCleanup(patcher.stop)

        class Unarmed(DefenderPlugin, config_type="unarmed"):
            type: str = "unarmed"

            def build_config(self, experiment_name, env_spec, prepared):
                return {}

        self.specification = {
            "experiment_name": "demo",
            "environment": {"environment_plugin": "mhbench", "environment_spec": "topology.json"},
            "defender": {"type": "unarmed"}}
        if "attacker_plugin" in ExperimentSpecs.model_fields:
            self.specification.update(attacker_plugin="scripted_chain", attacker_spec={})

    def assert_explains_missing_setup(self, message):
        self.assertIn("Defender plugin 'unarmed'", message)
        self.assertIn("Add to Unarmed in", message)
        self.assertIn("setup(self, experiment, cfg", message)

    def test_submission_names_the_missing_method_and_nothing_else(self):
        status, body = post("/experiments", self.specification)
        self.assertEqual(status, 422)
        self.assertEqual(len(body["detail"]), 1, body)
        self.assertEqual(body["detail"][0]["loc"][-1], "defender")
        self.assert_explains_missing_setup(body["detail"][0]["msg"])

    def test_validation_names_the_missing_method(self):
        status, body = post("/experiments/validate", [self.specification])
        self.assertEqual(status, 422)
        self.assert_explains_missing_setup(json.dumps(body))

    def test_every_base_class_names_its_missing_methods(self):
        for system, base in plugin_bases().items():
            if not base.__abstractmethods__:
                continue
            with self.subTest(system=system), self.assertRaises(ValueError) as raised:
                type("Incomplete", (base,), {}).model_validate({})
            for method in base.__abstractmethods__:
                self.assertIn(f"{method}(self", str(raised.exception))

    def test_file_submission_is_checked_as_a_file(self):
        status, body = post("/experiments", {"config": "experiment.yaml", "unknown": 1})
        self.assertEqual(status, 422)
        self.assertEqual({error["loc"][1] for error in body["detail"]}, {"file"}, body)


if __name__ == "__main__":
    unittest.main()
