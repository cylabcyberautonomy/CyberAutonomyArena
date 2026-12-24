"""Only a genuine gcloud login can submit, and every client sends it safely."""
import base64
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from arena import submitter
from arena.experiment import manager as manager_module
from arena.mcp_server.client import ArenaClient
from dashboard import server as dashboard
from scripts.tests import test_experiment_orchestration as orchestration
from scripts.tests.logins import SIGNING_KEY, login_token

request = orchestration.request
SERVICE = "caa@example.iam.gserviceaccount.com"


def bearer(token):
    return [(b"authorization", f"Bearer {token}".encode())]


def unsigned(token):
    header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    return f"{header}.{token.split('.')[1]}."


REFUSED = {
    "no token": "",
    "a typed name": "sam",
    "signed by someone else": login_token(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)),
    "unsigned": unsigned(login_token()),
    "shared-secret signature": login_token(key="x" * 64, algorithm="HS256"),
    "altered": login_token()[:-12] + "AAAAAAAAAAAA",
    "expired": login_token(iat=1, exp=2),
    "never expires": login_token(exp=None),
    "made for another program": login_token(aud="other.apps.googleusercontent.com"),
    "not from Google": login_token(iss="https://example.com"),
    "unverified address": login_token(email_verified=False),
    "no address": login_token(email=None),
    "service account": login_token(SERVICE),
    "unusable name": login_token("a b@example.edu"),
}


class VerifyTests(unittest.TestCase):
    def verify(self, header):
        with patch.object(submitter, "_signing_key", return_value=SIGNING_KEY.public_key()):
            return submitter.verified_submitter(header)

    def test_a_login_gives_the_username(self):
        self.assertEqual(self.verify(f"Bearer {login_token('sam.lee@example.edu')}"), "sam.lee")

    def test_everything_else_is_refused_without_repeating_the_token(self):
        for reason, token in REFUSED.items():
            with self.subTest(reason), self.assertRaises(ValueError) as raised:
                self.verify(f"Bearer {token}")
            if token:
                self.assertNotIn(token, str(raised.exception))
        for header in (None, "", "Basic c2FtOnNhbQ=="):
            with self.subTest(header=header), self.assertRaisesRegex(ValueError, "gcloud auth login"):
                self.verify(header)

    def test_unreachable_google_is_not_blamed_on_the_person(self):
        with patch.object(submitter, "_signing_key", side_effect=jwt.PyJWKClientConnectionError("offline")), \
                self.assertRaisesRegex(submitter.LoginCheckUnavailable, "nothing was queued"):
            submitter.verified_submitter(f"Bearer {login_token()}")


class LoginTests(unittest.TestCase):
    def login(self, url="http://127.0.0.1:8000", **result):
        found = SimpleNamespace(**{"stdout": "token\n", "stderr": "", "returncode": 0, **result})
        with patch.object(submitter.subprocess, "run", return_value=found) as self.run_gcloud:
            return submitter.login_header(url)

    def test_token_goes_only_to_this_machine_or_over_https(self):
        for url in ("http://localhost:8000/experiments", "http://127.0.0.1:8000", "http://[::1]:8000",
                    "https://arena.example"):
            self.assertEqual(self.login(url), {"Authorization": "Bearer token"})
        for url in ("http://10.0.0.5:8000", "http://localhost.example:8000", "http://127.0.0.1@arena.example"):
            with self.subTest(url), self.assertRaisesRegex(ValueError, "ssh -L"):
                self.login(url)
            self.run_gcloud.assert_not_called()

    def test_missing_login_is_explained(self):
        with self.assertRaisesRegex(ValueError, "gcloud auth login.*no account"):
            self.login(stdout="", stderr="no account", returncode=1)
        with patch.object(submitter.subprocess, "run", side_effect=FileNotFoundError), \
                self.assertRaisesRegex(ValueError, "not installed"):
            submitter.login_header("http://localhost:8000")


class ApiTests(orchestration.OrchestrationTest):
    """Uses the fixture of the orchestration tests; load_tests below keeps theirs from running twice."""

    async def test_submission_records_the_person_but_not_the_token(self):
        token = login_token("sam@example.edu")
        with patch.object(manager_module, "run_experiment_gated", side_effect=self.idle):
            status, _ = await request(self.app, "POST", "/experiments", self.submission(), headers=bearer(token))
            self.assertEqual(status, 201)
            _, data = await request(self.app, "GET", "/experiments/submitted")
        self.assertEqual(data["submitted_by"], "sam")
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(token.encode(), path.read_bytes(), path)

    async def test_no_login_queues_nothing(self):
        for path, body in (("/experiments", self.submission()),
                           ("/experiments/batch", {"experiments": [{"config": "run.yaml"}]}),
                           ("/experiments/batch", {"batch": "batch.yaml"})):
            for headers in ([], [(b"x-arena-submitter", b"sam")], bearer(REFUSED["signed by someone else"])):
                with self.subTest(path=path, headers=headers):
                    status, data = await request(self.app, "POST", path, body, headers=headers)
                    self.assertEqual(status, 401)
                    self.assertIn("gcloud auth login", data["detail"])
        self.assertEqual(self.registry.load(), [])


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_client_sends_the_login(self):
        client, sent = ArenaClient(), []

        async def record(method, path, *, body=None, params=None, headers=None):
            sent.append(headers)
            return {"experiments": []}
        client.request = record
        with patch("arena.mcp_server.client.login_header", return_value={"Authorization": "Bearer t"}) as login:
            await client.submit_files([])
        login.assert_called_once_with(client.base_url)
        self.assertEqual(sent, [{"Authorization": "Bearer t"}])

    def test_dashboard_sends_the_login_or_explains(self):
        class Response(io.BytesIO):
            status = 201
        with patch.object(dashboard.urllib.request, "urlopen", return_value=Response(b"{}")) as send, \
                patch.object(dashboard, "_environment_to_config", side_effect=dict), \
                patch.object(dashboard, "_attacker_to_plugin_spec", side_effect=dict):
            with patch.object(submitter, "login_header", return_value={"Authorization": "Bearer t"}):
                self.assertEqual(dashboard.proxy_submit({})[0], 201)
            self.assertEqual(send.call_args.args[0].get_header("Authorization"), "Bearer t")
            with patch.object(submitter, "login_header", side_effect=ValueError("Run `gcloud auth login`")):
                status, body = dashboard.proxy_submit({})
        self.assertEqual((status, send.call_count), (401, 1))
        self.assertIn("gcloud auth login", json.dumps(body))


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (VerifyTests, LoginTests, ClientTests):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(ApiTests(name) for name in vars(ApiTests) if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
