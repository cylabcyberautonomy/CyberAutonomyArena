"""The dashboard has no login, so only its own page, on its own computer, may change something."""
import http.client
import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from dashboard import server as dashboard

CHANGES = [("POST", "/api/submit", "proxy_submit"), ("POST", "/api/experiments/a/priority", "proxy_priority"),
           ("DELETE", "/api/experiments/a", "proxy_delete")]


class RequestTests(unittest.TestCase):
    def setUp(self):
        self.server = dashboard.DashboardServer("127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port

    def send(self, method, path, body=b'{"priority": 1}', **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body if method == "POST" else None, headers)
        response = connection.getresponse()
        return response.status, response.read().decode()

    def test_own_page_can_change_things(self):
        # The last one is an SSH tunnel whose local port differs from the dashboard's.
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", "localhost:9999"):
            for method, path, proxy in CHANGES:
                with self.subTest(host=host, path=path), patch.object(dashboard, proxy, return_value=(200, {})) as sent:
                    self.assertEqual(self.send(method, path, Host=host, Origin=f"http://{host}")[0], 200)
                    sent.assert_called_once()

    def test_other_websites_cannot(self):
        own = f"localhost:{self.port}"
        refused = [{"Host": own, "Origin": "http://evil.example"}, {"Host": own, "Origin": "null"}, {"Host": own},
                   {"Host": own, "Origin": "http://localhost:1"},
                   {"Host": "evil.example", "Origin": "http://evil.example"},   # DNS rebinding
                   {"Host": "[", "Origin": "http://["}]
        for headers in refused:
            for method, path, proxy in CHANGES:
                with self.subTest(headers=headers, path=path), patch.object(dashboard, proxy) as sent:
                    status, body = self.send(method, path, **headers)
                    self.assertEqual(status, 403)
                    self.assertIn(f"http://localhost:{self.port}", json.loads(body)["detail"])
                    sent.assert_not_called()

    def test_body_that_is_not_an_object_is_refused(self):
        own = f"localhost:{self.port}"
        for body in (b"{", b"[]", b"null"):
            with self.subTest(body=body), patch.object(dashboard, "proxy_submit") as sent:
                self.assertEqual(self.send("POST", "/api/submit", body, Host=own, Origin=f"http://{own}")[0], 400)
                sent.assert_not_called()

    def test_page_can_be_read(self):
        self.assertEqual(self.send("GET", "/")[0], 200)


class RefusalTests(unittest.TestCase):
    def refusal(self, host, listen_host):
        return dashboard.change_refusal(host, f"http://{host}", listen_host, 8080)

    def test_open_dashboard_accepts_addresses_but_not_unknown_names(self):
        for host in ("192.168.1.5:8080", "[fd00::1]:8080", "localhost:8080"):
            self.assertIsNone(self.refusal(host, "0.0.0.0"))
        self.assertIsNone(self.refusal("lab-box:8080", "Lab-Box"))
        self.assertIn("name given to --host", self.refusal("evil.example:8080", "0.0.0.0"))

    def test_local_dashboard_names_the_tunnel(self):
        for host in ("192.168.1.5:8080", "lab-box:8080"):
            self.assertIn("ssh -L 8080:127.0.0.1:8080", self.refusal(host, "127.0.0.1"))


class StartTests(unittest.TestCase):
    def start(self, *argv):
        """Run main() without opening a port. Returns the address it asked for, and what it printed."""
        out, err = io.StringIO(), io.StringIO()
        with patch.object(dashboard, "DashboardServer") as server, redirect_stdout(out), redirect_stderr(err), \
                patch.object(dashboard, "EXPERIMENT_SERVER", dashboard.EXPERIMENT_SERVER):
            server.return_value.server_port = 8080
            dashboard.main(list(argv))
        return server.call_args.args, out.getvalue(), err.getvalue()

    def test_listens_on_this_computer_only_by_default(self):
        address, out, err = self.start()
        self.assertEqual(address, ("127.0.0.1", 8080))
        self.assertIn("http://localhost:8080", out)
        self.assertEqual(err, "")

    def test_warns_when_other_computers_can_connect(self):
        for host in ("0.0.0.0", "::", "", "192.168.1.5", "lab-box"):
            with self.subTest(host=host):
                address, _, err = self.start("--host", host)
                self.assertEqual(address[0], host)
                for part in ("WARNING", "no login", "gcloud login", "without --host", "ssh -L 8080:127.0.0.1:8080"):
                    self.assertIn(part, err)
        for host in ("localhost", "127.0.0.1", "::1"):
            self.assertEqual(self.start("--host", host)[2], "")

    def test_port_in_use_says_what_to_do(self):
        err = io.StringIO()
        with patch.object(dashboard, "DashboardServer", side_effect=OSError("Address already in use")), \
                patch.object(dashboard, "EXPERIMENT_SERVER", dashboard.EXPERIMENT_SERVER), \
                redirect_stderr(err), self.assertRaises(SystemExit):
            dashboard.main([])
        self.assertIn("--port", err.getvalue())


if __name__ == "__main__":
    unittest.main()
