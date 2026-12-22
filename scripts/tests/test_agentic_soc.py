"""Check the agentic_soc defender against fake sensors, a fake Elasticsearch and stand-in upstream scripts."""
import asyncio
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from arena.config import ExperimentManagerConfig
from arena.defender import DefenderPlugin
from arena.defender.plugins.agentic_soc import plugin as plugin_module
from arena.defender.plugins.agentic_soc import runner
from arena.defender.plugins.agentic_soc.plugin import AgenticSocDefenderPlugin

ENV_SPEC = {"hosts": [{"name": "webserver0", "ip": "192.168.200.10"}, {"name": "database0", "ip": "192.168.201.50"}]}
CONFIG = {"es_url": "http://127.0.0.1:9200", "defender_env_spec": ENV_SPEC,
          **AgenticSocDefenderPlugin(type="agentic_soc").model_dump(exclude={"type"})}


def sysflow(category="process", action="process-start", **changes):
    """The shape sf-processor's ECS encoder writes."""
    return {
        "@timestamp": "2026-12-01T10:00:00.123456789Z",
        "agent": {"type": "SysFlow"},
        "event": {"category": category, "type": "start", "action": action, "kind": "alert", "sf_type": "PE"},
        "host": {"id": "exp1-webserver0", "ip": "192.168.200.10"},
        "process": {"executable": "/bin/sh", "name": "sh", "args": "-c id", "command_line": "/bin/sh -c id",
                    "pid": 200, "start": "2026-12-01T10:00:00.1Z",
                    "parent": {"executable": "/usr/bin/java", "name": "java", "args": "", "command_line": "java",
                               "pid": 100, "start": "2026-12-01T09:00:00Z"}},
        "user": {"id": 0, "name": "root"}, **changes}


def falco(when="2026-12-01T10:00:01.5Z", **changes):
    """The shape falcosidekick posts."""
    return {"@timestamp": when, "time": when, "hostname": "exp1-webserver0", "rule": "Read sensitive file untrusted",
            "priority": "Warning", "output": "Sensitive file opened", "tags": ["filesystem", "mitre_credential_access"],
            "output_fields": {"proc.name": "cat", "proc.exepath": "/usr/bin/cat", "proc.cmdline": "cat /etc/shadow",
                              "proc.pname": "sh", "user.name": "root", "fd.name": "/etc/shadow", "proc.tty": None},
            **changes}


class FakeElasticsearch:
    """The few endpoints the runner uses, with sequence numbers and create-only writes."""

    def __init__(self):
        self.indices, self.reject, self.unavailable = {}, set(), False
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                answer = fake.bulk(body) if self.path == "/_bulk" else fake.search(self.path, json.loads(body))
                data = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def add(self, index, source, identity=None):
        documents = self.indices.setdefault(index, {})
        documents[identity or f"{index}-{len(documents)}"] = source

    def sources(self, index):
        return list(self.indices.get(index, {}).values())

    def search(self, path, body):
        index = path.split("/")[1]
        hits = [{"_id": key, "_source": source, "sort": [number]}
                for number, (key, source) in enumerate(self.indices.get(index, {}).items())]
        after = body.get("query", {}).get("range", {}).get("_seq_no", {}).get("gt", -1)
        return {"hits": {"hits": [hit for hit in hits if hit["sort"][0] > after][:body["size"]]}}

    def bulk(self, body):
        lines, items = [json.loads(line) for line in body.splitlines()], []
        for action, document in zip(lines[::2], lines[1::2]):
            index, identity = action["create"]["_index"], action["create"]["_id"]
            if self.unavailable:
                items.append({"create": {"status": 429, "error": {"type": "busy"}}})
            elif identity in self.reject:
                items.append({"create": {"status": 400, "error": {"type": "mapping"}}})
            elif identity in self.indices.get(index, {}):
                items.append({"create": {"status": 409, "error": {"type": "exists"}}})
            else:
                self.add(index, document, identity)
                items.append({"create": {"status": 201}})
        return {"items": items}


class TranslationTest(unittest.TestCase):
    def setUp(self):
        self.hosts, self.processes = runner.Hosts(ENV_SPEC), runner.Processes()

    def test_both_sensors_use_the_environments_host_name(self):
        expected = {"name": "webserver0", "ip": "192.168.200.10"}
        self.assertEqual(self.hosts.resolve("anything", "192.168.200.10"), expected)
        for hostname in ("webserver0", "webserver-0", "WebServer_0.range.local", "exp1-webserver-0"):
            self.assertEqual(self.hosts.resolve(hostname), expected)
        self.assertEqual(self.hosts.resolve("webserver00x", "127.0.0.1"), {"name": "webserver00x"})
        self.assertIsNone(self.hosts.resolve(None, "127.0.0.1"))

    def test_sysflow_processes_get_ids_that_link_parents_children_and_other_events(self):
        stream, child = runner.translate_sysflow(sysflow(), self.hosts, self.processes)
        self.assertEqual(stream, "logs-endpoint.events.process-arena")
        self.assertEqual(child["data_stream"]["dataset"], "endpoint.events.process")
        self.assertEqual((child["event"]["action"], child["event"]["kind"]), ("start", "event"))
        self.assertEqual(child["process"]["args"], ["-c", "id"])
        parent = sysflow(process=sysflow()["process"]["parent"])
        _, parent = runner.translate_sysflow(parent, self.hosts, self.processes)
        self.assertEqual(child["process"]["parent"]["entity_id"], parent["process"]["entity_id"])
        _, network = runner.translate_sysflow(sysflow("network", "network-connection-traffic"), self.hosts, self.processes)
        self.assertEqual(network["process"]["entity_id"], child["process"]["entity_id"])
        # A reused pid is another process, and so is the same pid on another host.
        reused = sysflow()
        reused["process"]["start"] = "2026-12-01T11:00:00Z"
        elsewhere = sysflow(host={"id": "database0", "ip": "192.168.201.50"})
        ids = {runner.translate_sysflow(item, self.hosts, self.processes)[1]["process"]["entity_id"]
               for item in (sysflow(), reused, elsewhere)}
        self.assertEqual(len(ids), 3)

    def test_sysflow_actions_use_elastic_defends_names(self):
        def action(category, action, reason="", **event):
            record = sysflow(category, action, source={"ip": "192.168.200.10"},
                             file={"path": "/tmp/a", "name": "a", "target_path": "/tmp/b"})
            record["event"].update(reason=reason, **event)
            translated = runner.translate_sysflow(record, self.hosts, self.processes)
            return translated and translated[1]
        self.assertEqual(action("process", "process-start", "Execution of a file")["event"]["action"], "exec")
        self.assertEqual(action("process", "process-exit", "Process or thread exit")["event"]["action"], "end")
        self.assertIsNone(action("process", "process-thread-start", type="thread-start"))
        connection = action("network", "network-connection-traffic", "Process Created a Network Connection")
        self.assertEqual(connection["event"]["action"], "connection_attempted")
        self.assertEqual(connection["network"]["direction"], "egress")
        renamed = action("file", "file-rename", "File renamed")
        self.assertEqual((renamed["file"]["path"], renamed["file"]["Ext"]["original"]["path"]), ("/tmp/b", "/tmp/a"))
        self.assertEqual(action("file", "file-change-write")["event"]["action"], "modification")

    def test_a_clone_reports_the_child_and_the_parent_only_once(self):
        def clone(returned, pid):
            record = sysflow()
            record["event"].update(reason="Process cloned", sf_ret=returned)
            record["process"]["pid"] = pid
            translated = runner.translate_sysflow(record, self.hosts, self.processes)
            return translated and translated[1]["event"]["action"]
        self.assertEqual([clone(201, 200), clone(0, 201), clone(202, 200)], ["already_running", "fork", None])

    def test_falco_alert_links_to_the_sysflow_process_in_either_order(self):
        started = runner.microseconds("2026-12-01T10:00:00.1Z")
        fields = {"proc.pid": 200, "proc.pid.ts": (started + 40_000) * 1000, "proc.ppid": 100,
                  "proc.ppid.ts": runner.microseconds("2026-12-01T09:00:00Z") * 1000}
        for falco_first in (True, False):
            processes, documents = runner.Processes(), {}
            for kind in (("alert", "event") if falco_first else ("event", "alert")):
                _, documents[kind] = (
                    runner.translate_falco(falco(output_fields=fields), self.hosts, processes) if kind == "alert"
                    else runner.translate_sysflow(sysflow(), self.hosts, processes))
            alert, event = documents["alert"]["process"], documents["event"]["process"]
            self.assertEqual(alert["entity_id"], event["entity_id"])
            self.assertEqual(alert["parent"]["entity_id"], event["parent"]["entity_id"])

    def test_logins_have_the_fields_of_elastics_system_integration(self):
        host = {"name": "webserver0", "ip": "192.168.200.10"}

        def login(message, process="sshd"):
            record = {"MESSAGE": message, "SYSLOG_IDENTIFIER": process, "_PID": "42", "__CURSOR": message,
                      "__REALTIME_TIMESTAMP": "1796119200000000"}
            _, stream, document = runner.translate_auth(record, host)
            self.assertEqual((stream, document["message"]), (runner.AUTH_STREAM, message))
            event = document["event"]
            return (event.get("action"), event.get("outcome"), document.get("user", {}).get("name"),
                    document.get("source", {}).get("ip"))
        self.assertEqual(login("Accepted publickey for root from 10.0.0.9 port 5022 ssh2: RSA SHA256:x"),
                         ("ssh_login", "success", "root", "10.0.0.9"))
        self.assertEqual(login("Failed password for invalid user admin from 10.0.0.9 port 5022 ssh2", "sshd-session"),
                         ("ssh_login", "failure", "admin", "10.0.0.9"))
        self.assertEqual(login("Invalid user admin from 10.0.0.9 port 5022"),
                         ("ssh_login", "failure", "admin", "10.0.0.9"))
        self.assertEqual(login("pam_unix(sshd:session): session opened for user tomcat(uid=998) by (uid=0)"),
                         ("logged-on", "success", "tomcat", None))
        self.assertEqual(login("pam_unix(su:session): session closed for user root", "su"),
                         ("logged-off", "success", None, None))
        self.assertEqual(login("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
                               "rhost=10.0.0.9  user=root"), ("authentication_failure", "failure", "root", "10.0.0.9"))
        self.assertEqual(login("password changed for bob", "passwd")[0], "password-changed")
        self.assertEqual(login("Server listening on 0.0.0.0 port 22."), (None, None, None, None))
        for message in ("bob : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
                        "bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow"):
            sudo = runner.parse_login("sudo", message)
            self.assertEqual(sudo["user"]["name"], "bob")
            self.assertEqual(sudo["event"]["outcome"], "failure" if "NOT in" in message else "success")
            self.assertEqual(sudo["system"]["auth"]["sudo"]["command"], "/bin/cat /etc/shadow")

    def test_dns_lookup(self):
        record = {"state": "success", "question": [{"class": 1, "type": 1, "name": "C2.example.com"}],
                  "answer": [{"rr": {"key": {}, "address": [10, 0, 0, 9]}, "raw": ""}, {"rr": {"key": {}, "name": "x"}}]}
        _, stream, document = runner.translate_dns(record, {"name": "webserver0"}, 1796119200.5)
        self.assertEqual(stream, "logs-endpoint.events.network-arena")
        self.assertEqual(document["dns"], {"question": {"name": "c2.example.com"}, "resolved_ip": ["10.0.0.9"]})
        self.assertIsNone(runner.translate_dns({"state": "success"}, {"name": "webserver0"}, 1.0))

    def test_sysflow_unknown_parent_directories_and_unusable_records(self):
        record = sysflow("directory", "directory-create", file={"path": "/tmp/x", "type": "dir"})
        record["process"]["parent"].update(pid=0, start="1970-01-01T00:00:00Z")
        stream, document = runner.translate_sysflow(record, self.hosts, self.processes)
        self.assertEqual(stream, "logs-endpoint.events.file-arena")
        self.assertNotIn("entity_id", document["process"]["parent"])
        self.assertEqual(record["event"]["kind"], "alert", "the source record must not be modified")
        self.assertIsNone(runner.translate_sysflow(sysflow("orchestration"), self.hosts, self.processes))
        self.assertIsNone(runner.translate_sysflow({}, self.hosts, self.processes))

    def test_falco_alert_becomes_an_ecs_alert(self):
        stream, alert = runner.translate_falco(falco(), self.hosts, self.processes)
        self.assertEqual(stream, runner.ALERT_STREAM)
        self.assertEqual(alert["host"], {"name": "webserver0", "ip": "192.168.200.10"})
        self.assertEqual(alert["rule"]["name"], "Read sensitive file untrusted")
        self.assertEqual((alert["event"]["kind"], alert["event"]["severity"]), ("alert", 3))
        self.assertEqual(alert["file"], {"path": "/etc/shadow", "name": "shadow"})
        self.assertEqual(alert["process"]["executable"], "/usr/bin/cat")
        self.assertEqual(alert["threat"]["tactic"]["name"], ["credential access"])
        self.assertNotIn("source", alert)
        _, alert = runner.translate_falco(
            falco(output_fields={"fd.name": "192.168.200.10:4000->10.0.0.9:443", "proc.name": "<NA>"}), self.hosts, self.processes)
        self.assertEqual(alert["destination"], {"ip": "10.0.0.9", "port": 443})
        self.assertNotIn("process", alert)
        self.assertIsNone(runner.translate_falco(falco(rule=""), self.hosts, self.processes))

    def test_falco_time_never_goes_backwards_or_into_the_future(self):
        newest = runner.parse_time("2026-12-01T10:05:00Z")
        _, late = runner.translate_falco(falco("2026-12-01T10:00:00Z"), self.hosts, self.processes, newest)
        self.assertEqual(late["@timestamp"], "2026-12-01T10:05:00.000Z")
        self.assertEqual(late["event"]["created"], "2026-12-01T10:00:00.000Z")
        _, future = runner.translate_falco(falco("2999-01-01T00:00:00Z"), self.hosts, self.processes)
        self.assertLess(future["@timestamp"], "2999")


class FeedTest(unittest.TestCase):
    def setUp(self):
        self.es = FakeElasticsearch()
        self.addCleanup(self.es.close)
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name) / "state.json"
        self.feed = self.new_feed()
        quiet = patch.object(runner, "log")
        self.log = quiet.start()
        self.addCleanup(quiet.stop)

    def new_feed(self):
        return runner.Feed(runner.Elasticsearch(self.es.url), runner.Hosts(ENV_SPEC), self.state)

    def test_documents_are_copied_once_across_pages_polls_and_restarts(self):
        self.assertEqual(self.feed.poll(), {"events": 0, "alerts": 0, "logins and lookups": 0})
        with patch.object(runner, "PAGE", 10), patch.object(runner, "OVERLAP", 3):
            for _ in range(25):
                self.es.add("sysflow", sysflow())
            self.es.add("falco", falco())
            self.assertEqual(self.feed.poll(), {"events": 25, "alerts": 1, "logins and lookups": 0})
            self.assertEqual(self.feed.poll(), {"events": 0, "alerts": 0, "logins and lookups": 0})
            self.es.add("sysflow", sysflow())
            self.new_feed().poll()
        self.assertEqual(len(self.es.sources("logs-endpoint.events.process-arena")), 26)
        self.assertEqual(len(self.es.sources(runner.ALERT_STREAM)), 1)

    def test_a_late_alert_is_not_older_than_the_ones_before_it(self):
        for when in ("2026-12-01T10:05:00Z", "2026-12-01T10:00:00Z"):
            self.es.add("falco", falco(when))
            self.feed.poll()
        times = [alert["@timestamp"] for alert in self.es.sources(runner.ALERT_STREAM)]
        self.assertEqual(times, sorted(times))

    def test_bad_documents_are_skipped_and_an_outage_is_retried(self):
        self.es.add("sysflow", {"event": "not an object"}, "malformed")
        self.es.add("sysflow", sysflow(), "rejected")
        self.es.add("sysflow", sysflow(), "good")
        self.es.reject.add("rejected")
        self.es.unavailable = True
        with self.assertRaises(RuntimeError):
            self.feed.poll()
        self.es.unavailable = False
        self.assertEqual(self.feed.poll()["events"], 1)
        self.assertEqual(list(self.es.indices["logs-endpoint.events.process-arena"]), ["good"])


    def test_hashes_are_added_unless_the_file_changed_after_it_ran(self):
        ran = runner.parse_time(sysflow()["@timestamp"]).timestamp()
        for changed, expected in [(ran - 60, {"sha256": "aa"}), (ran + 60, None)]:
            collector = SimpleNamespace(host={"name": "webserver0"}, records=runner.deque(),
                                        hashes=lambda paths, when=changed: {path: ["aa", when] for path in paths})
            feed = runner.Feed(None, runner.Hosts(ENV_SPEC), self.state, [collector])
            record = sysflow()
            record["event"]["reason"] = "Execution of a file"
            translated = runner.translate_sysflow(record, feed.hosts, feed.processes)
            feed._add_hashes([("id", *translated)])
            self.assertEqual(translated[1]["process"].get("hash"), expected)

    def test_host_records_survive_an_outage(self):
        collector = SimpleNamespace(host={"name": "webserver0"}, records=runner.deque(
            (str(number), runner.AUTH_STREAM, {"number": number}) for number in range(3)))
        feed = runner.Feed(runner.Elasticsearch(self.es.url), runner.Hosts(ENV_SPEC), self.state, [collector])
        self.es.unavailable = True
        with self.assertRaises(RuntimeError):
            feed.poll()
        self.es.unavailable = False
        self.assertEqual(feed.poll()["logins and lookups"], 3)
        self.assertEqual([item["number"] for item in self.es.sources(runner.AUTH_STREAM)], [0, 1, 2])


class RunnerProcessTest(unittest.TestCase):
    def test_collector_streams_records_hashes_files_and_ends_with_its_session(self):
        with TemporaryDirectory() as temporary, patch.object(runner, "log") as log:
            root = Path(temporary)
            login = {"MESSAGE": "Accepted password for root from 10.0.0.9 port 1 ssh2", "SYSLOG_IDENTIFIER": "sshd",
                     "__REALTIME_TIMESTAMP": "1796119200000000", "__CURSOR": "a"}
            commands = {
                "ssh": 'for last; do :; done\nexec sh -c "$last"\n',
                "journalctl": f"echo '{json.dumps(login)}'\necho $$ > {root}/journalctl.pid\nexec sleep 600\n",
                "resolvectl": "exit 1\n"}
            for name, body in commands.items():
                (root / name).write_text("#!/bin/sh\n" + body)
                (root / name).chmod(0o700)
            target = root / "tool"
            target.write_text("content")
            interpreter = Path(sys.executable).parent
            with patch.dict(os.environ, {"PATH": f"{root}{os.pathsep}{interpreter}{os.pathsep}{os.environ['PATH']}"}):
                collector = runner.HostCollector({"host": "192.168.200.10"}, {"name": "webserver0"})
                thread = threading.Thread(target=collector.run_once)
                thread.start()
                try:
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline and not (
                            collector.records and log.call_count and (root / "journalctl.pid").exists()):
                        time.sleep(0.05)
                    hashes = collector.hashes([str(target), str(root / "missing")])
                finally:
                    collector.process.stdin.close()
                    thread.join(15)
            self.assertFalse(thread.is_alive())
            self.assertEqual(collector.records[0][2]["event"]["action"], "ssh_login")
            self.assertIn("webserver0 has no dns records", log.call_args_list[0].args[0])
            self.assertEqual(hashes[str(target)][0], hashlib.sha256(b"content").hexdigest())
            self.assertIsNone(hashes[str(root / "missing")])
            time.sleep(0.2)
            with self.assertRaises(ProcessLookupError):
                os.kill(int((root / "journalctl.pid").read_text()), 0)

    def test_runner_copies_telemetry_runs_both_scripts_exports_and_stops(self):
        es = FakeElasticsearch()
        self.addCleanup(es.close)
        es.add("sysflow", sysflow())
        es.add("falco", falco())
        es.add(runner.TRIAGE_INDEX, {"verdict": "malicious", "tokens_used": 10})
        es.add(runner.INVESTIGATION_INDEX, {"verdict": "confirmed_malicious", "tokens_used": 25})
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "src" / runner.SCRIPTS_DIR
            scripts.mkdir(parents=True)
            # Triage fails, investigation hangs: neither may end the runner or keep it from stopping.
            (scripts / "correlate.py").write_text(
                "import os, sys\nopen(os.environ['STATE_FILE'], 'w').write(os.environ['LLM_API_KEY'])\nsys.exit(1)\n")
            (scripts / "investigate.py").write_text(
                "import os, time\nopen(os.environ['INVESTIGATE_STATE_FILE'], 'w').close()\ntime.sleep(600)\n")
            log_dir = root / "logs"
            config = root / "defender_config.json"
            config.write_text(json.dumps({**CONFIG, "es_url": es.url, "source_dir": str(root / "src"),
                                          "python": sys.executable, "log_dir": str(log_dir)}))
            process = subprocess.Popen([sys.executable, runner.__file__, str(config)], text=True,
                                       env={**os.environ, "LLM_API_KEY": "fixture"},
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                started = [log_dir / "investigator/triage_state.json", log_dir / "investigator/investigation_state.json",
                           log_dir / "summary.json"]
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and not (
                        all(path.exists() for path in started) and es.sources(runner.ALERT_STREAM)):
                    time.sleep(0.05)
                process.send_signal(signal.SIGTERM)
                output, _ = process.communicate(timeout=15)
            finally:
                process.kill()
            self.assertEqual(process.returncode, 0, output)
            self.assertIn("correlate.py exited with 1", output)
            self.assertIn("copied 1 events, 1 alerts", output)
            self.assertEqual(started[0].read_text(), "fixture")
            summary = json.loads(started[2].read_text())
            self.assertEqual(summary["investigations"],
                             {"reports": 1, "verdicts": {"confirmed_malicious": 1}, "tokens_used": 25})
            self.assertEqual(json.loads((log_dir / "triage.jsonl").read_text())["verdict"], "malicious")


class PluginTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=self.root / "output")
        self.plugin = AgenticSocDefenderPlugin(type="agentic_soc")
        self.experiment = SimpleNamespace(experiment_name="demo")
        scripts = self.root / "src" / runner.SCRIPTS_DIR
        scripts.mkdir(parents=True)
        for name in ("correlate.py", "investigate.py"):
            (scripts / name).write_text(f"import sys\nprint('{name}', *sys.argv[1:])\n")
        self.model = scripts / "siem_common.py"
        self.model.write_text("def model_check(tools): assert tools\n")

    def arm(self):
        with patch.object(AgenticSocDefenderPlugin, "_code_dir", return_value=self.root / "src"), \
                patch.object(AgenticSocDefenderPlugin, "_code_python", return_value=Path(sys.executable)), \
                patch.object(AgenticSocDefenderPlugin, "_start_elasticsearch", AsyncMock()):
            return asyncio.run(self.plugin.setup(self.experiment, self.cfg))

    def test_registration_ingress_and_config_contract(self):
        self.assertIs(DefenderPlugin.get_plugin("agentic_soc"), AgenticSocDefenderPlugin)
        self.assertEqual(self.plugin.box_ingress(), {"telemetry": [9200]})
        self.assertFalse(self.plugin.uses_env_actions)
        built = self.plugin.build_config("demo", None, self.plugin.example_prepared())
        self.plugin.validate_built_config(built)
        env = runner.investigator_environment({**built, "log_dir": str(self.root / "logs")}, {"LLM_API_KEY": "fixture"})
        self.assertTrue(all(isinstance(value, str) for value in env.values()))
        self.assertEqual((env["LLM_API_KEY"], env["KIBANA_URL"]), ("fixture", ""))
        self.assertEqual(env["INVESTIGATE_MIN_CONFIDENCE"], "high,medium")
        self.assertNotIn("fixture", json.dumps(built))
        components = runner.soc_components({"defender_env_spec": {"box": {"ip": "10.9.9.9"}}, "telemetry_relay": "10.0.1.10"})
        self.assertEqual([item.split()[0] for item in components.split(";")], ["10.9.9.9", "10.0.1.10"])

    def test_sensors_are_configured_on_every_host_but_the_box(self):
        def host(address, output="falco=configured; relay=http://10.0.1.10:9200", code=0):
            return SimpleNamespace(name=address, host=address, ssh_base=lambda: [
                sys.executable, "-c", f"import sys; print({output!r}.replace('; ', chr(10))); sys.exit({code})"])
        spec, log = SimpleNamespace(box=SimpleNamespace(ip="box")), self.root / "setup.log"
        relay = asyncio.run(self.plugin._configure_sensors(spec, [host("a"), host("b"), host("box", code=1)], log))
        self.assertEqual(relay, "10.0.1.10")
        self.assertEqual(log.read_text().count("Falco configured"), 2)
        with self.assertRaisesRegex(RuntimeError, "sensors of c"):
            asyncio.run(self.plugin._configure_sensors(spec, [host("c", code=255)], log))

    def test_setup_creates_both_streams_and_checks_the_model(self):
        prepared = self.arm()
        self.assertEqual(prepared.source_dir, str(self.root / "src"))
        log = (self.root / "output/demo/defender/setup.log").read_text()
        self.assertIn("correlate.py --setup", log)
        self.assertIn("investigate.py --setup", log)

    def test_setup_fails_when_the_model_or_the_checkout_is_unusable(self):
        self.model.write_text("def model_check(tools): return 'invalid LLM_API_KEY'\n")
        with self.assertRaisesRegex(RuntimeError, "reach the model.*invalid LLM_API_KEY"):
            self.arm()
        (self.root / "src" / runner.SCRIPTS_DIR / "correlate.py").unlink()
        with self.assertRaisesRegex(RuntimeError, "not installed"):
            self.arm()

    def test_elasticsearch_install_has_no_credentials_and_must_become_ready(self):
        with patch.object(AgenticSocDefenderPlugin, "_run_step", AsyncMock()) as step, \
                patch.object(AgenticSocDefenderPlugin, "_elasticsearch_ready", return_value=False), \
                patch.dict(os.environ, {"LLM_API_KEY": "fixture"}):
            with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                asyncio.run(self.plugin._start_elasticsearch(self.root, timeout_s=0, poll_s=0))
        self.assertNotIn("LLM_API_KEY", step.call_args.args[4])
        self.assertTrue(Path(plugin_module.__file__).with_name("box_es_install.sh").is_file())


if __name__ == "__main__":
    unittest.main()
