"""The vigil defender: the plugin's config + box contract, and its box runner (the Falco -> Vigil bridge)
against a local stand-in for Vigil's API and the box Elasticsearch. No box, no Vigil, no model."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import time
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.defender.env_spec import DefenderBox, DefenderEnvSpec, DefenderSetupAccess
from arena.defender.plugins.vigil import VigilDefenderPlugin
from arena.defender.plugins.vigil import plugin as vigil_plugin
from arena.defender.plugins.vigil.config import Settings
from arena.defender.plugins.vigil.plugin import PreparedVigil
from arena.secret_environment import redactor

_RUNNER = Path(vigil_plugin.__file__).with_name("runner.py")
_VIGIL = Path(os.environ.get("VIGIL_CHECKOUT") or "/no/vigil/checkout")


spec = importlib.util.spec_from_file_location("vigil_box_runner", _RUNNER)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def _falco(rule="Read sensitive file untrusted", host="webserver0", priority="Warning", ts="2026-11-24T10:00:00Z",
           ingest="2026-11-24T10:00:01Z"):
    return {"hostname": host, "rule": rule, "priority": priority, "time": ts, "source": "syscall",
            "output": f"{rule} (user=www-data file=/etc/shadow)", "tags": ["T1555", "mitre_credential_access"],
            "output_fields": {"user.name": "www-data", "proc.name": "cat", "fd.cip": "<NA>", "fd.sip": "10.0.2.5"},
            "arena": {"ingest_ts": ingest}}


_STAND_IN = """import json, os, pathlib, signal, sys, time
config = json.load(open(sys.argv[1]))
log_dir = pathlib.Path(config["log_dir"])
signal.signal(signal.SIGTERM, lambda *_: (log_dir.joinpath("stopped").write_text(""), sys.exit(0)))
log_dir.joinpath("saw_key").write_text(os.environ["OPENROUTER_API_KEY"])
log_dir.joinpath("defender_ready").write_text("armed")
time.sleep(60)
"""


class _Stub(BaseHTTPRequestHandler):
    """Vigil's API and the box Elasticsearch in one server: records every call, answers the few shapes used."""
    calls: list = []
    docs: list = []
    pending = [{"action_id": "a1", "action_type": "isolate_host", "target": "webserver0", "title": "Isolate"}]

    def log_message(self, *a):
        pass

    def _reply(self, payload, status=200):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded")
        body = dict(urllib.parse.parse_qsl(raw)) if form else (json.loads(raw) if raw else None)
        type(self).calls.append((self.command, self.path, body, self.headers.get("X-CSRF-Token")))
        if self.path.endswith("/_search"):
            since = ((body["query"].get("range") or {}).get("arena.ingest_ts") or {}).get("gte", "")
            hits = [{"_id": i, "_source": d} for i, d in type(self).docs if d["arena"]["ingest_ts"] >= since]
            return self._reply({"hits": {"hits": hits}})
        if self.path == "/api/llm/providers":
            return self._reply({"detail": "exists"}, 409)
        if self.path.startswith("/api/mcp/"):
            return self._reply({"detail": "no such server"}, 404)
        if self.path.startswith("/api/v1/approvals?status=pending"):
            return self._reply({"count": 1, "actions": type(self).pending})
        if self.path.startswith("/api/v1/agent-runs"):
            return self._reply({"runs": [{"run_id": "r-held", "status": "completed"}, {"run_id": "r-upheld", "status": "completed"},
                                         {"run_id": "r-live", "status": "running"}], "count": 3})
        if self.path.startswith("/runs/"):  # the agent layer's ledger
            held = "r-held" in self.path
            return self._reply({"events": [
                {"kind": "conclusion", "payload": {"value": {"disposition": "malicious", "proposed_actions": [
                    {"action_type": "isolate_host", "target": "webserver0", "reason": "again", "confidence": 0.9},
                    {"action_type": "block_ip", "target": "203.0.113.7", "reason": "c2", "confidence": 0.9}]}}},
                {"kind": "review", "payload": {"stance": "insufficient" if held else "uphold", "guarded": {
                    "asked": "malicious", "final": "needs_review" if held else "malicious"}}}]})
        if self.path.startswith("/api/v1/findings"):
            return self._reply({"findings": [{"finding_id": "f-1"}], "total": 1})
        self._reply({"ok": True})

    do_GET = do_POST = do_PUT = _handle


_ESTATE = {"defender_env_spec": {"box": {"ip": "10.0.9.5"}, "hosts": [
               {"name": "webserver0", "ip": "10.0.2.5"}, {"name": "db0", "ip": "10.0.3.5"},
               {"name": "laptop", "ip": "10.0.4.5", "access": "none"}, {"name": "defender", "ip": "10.0.9.5"}]},
           "defender_setup_access": [{"host": ip, "ssh_key": "/k"} for ip in ("10.0.2.5", "10.0.3.5", "10.0.4.5", "10.0.9.5")]}


class VigilTest(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"OPENROUTER_API_KEY": "sk-test"})
        environment.start()
        self.addCleanup(environment.stop)

    def replace(self, owner, name, value):
        patcher = patch.object(owner, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def set_env(name, value):
        os.environ[name] = value  # setUp restores the environment

    def directory(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def stub(self):
        _Stub.calls, _Stub.docs = [], []
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def box(self):
        """This machine as the defender box: a stand-in checkout and runner, and no Elasticsearch."""
        tmp_path = self.directory()
        engine = tmp_path / "engine"
        (engine / "logs").mkdir(parents=True)
        (engine / "start.sh").write_text("")
        (engine / "logs" / "daemon.log").write_text("triaged\n")
        (engine / ".env").write_text('AGENT_INTERNAL_TOKEN="minted-by-start-sh"\nTOKEN_MINUTES="60"\n')
        (engine / "shutdown_all.sh").write_text("touch was_shut_down\n")
        scripts = []

        async def run_script(script, log, timeout_s):
            scripts.append(script)
        self.replace(VigilDefenderPlugin, "_run_script", staticmethod(run_script))
        self.replace(VigilDefenderPlugin, "_elasticsearch_ready", staticmethod(lambda: True))
        self.replace(VigilDefenderPlugin, "_code_dir", lambda self, cfg: engine)
        self.set_env("OPENROUTER_API_KEY", "sk-test")
        plugin_file = tmp_path / "plugin" / "plugin.py"  # the runner is looked up beside it
        plugin_file.parent.mkdir()
        self.replace(vigil_plugin, "__file__", str(plugin_file))
        experiment = SimpleNamespace(experiment_name="e", _defender_env_spec=DefenderEnvSpec(box=DefenderBox(ip="10.0.9.5")))
        return SimpleNamespace(engine=engine, scripts=scripts, experiment=experiment, runner=plugin_file.with_name("runner.py"),
                               cfg=SimpleNamespace(output_dir=tmp_path / "out"), out=tmp_path / "out" / "e" / "defender")

    def test_config_and_runner_contract(self):
        plug = VigilDefenderPlugin(type="vigil", llm_model="openrouter/anthropic/claude-sonnet-4.5", approvals=["always_approve"])
        assert plug.llm_model == "anthropic/claude-sonnet-4.5"  # Vigil's provider takes the bare OpenRouter id
        assert plug.box_ingress() == {"telemetry": [9200]}
        assert VigilDefenderPlugin.settings_type is Settings and not VigilDefenderPlugin.uses_env_actions
        built = plug.build_config("e", None, VigilDefenderPlugin.example_prepared())
        VigilDefenderPlugin.validate_built_config(built)
        assert built["approvals"] == "always_approve" and built["es_url"] == "http://127.0.0.1:9200"
        assert built["falco_index"] == "falco" and built["vigil_dir"] == "/opt/arena/plugins/vigil/src"
        assert "OPENROUTER" not in json.dumps(built)  # the key stays in the environment, never the config
        assert VigilDefenderPlugin(type="vigil").approvals == "record"
        with self.assertRaisesRegex(ValueError, "record"):
            VigilDefenderPlugin(type="vigil", approvals="auto")
        with self.assertRaisesRegex(ValueError, "Falco priority"):
            VigilDefenderPlugin(type="vigil", min_priority="loud")
        assert VigilDefenderPlugin.ui_schema()["config_type"] == "vigil"

    def test_the_arena_builds_no_python_environment_for_the_checkout(self):
        tmp_path = self.directory()
        (tmp_path / "requirements.txt").write_text("x")  # Vigil has one; its own start.sh installs it
        assert not Settings(checkout=tmp_path).uses_python()

    def test_setup_start_stop_and_collect_on_the_box(self):
        box = self.box()
        box.runner.write_text(_STAND_IN)
        plug, access = VigilDefenderPlugin(type="vigil"), [DefenderSetupAccess(name="web", host="10.0.2.5", ssh_key="/k")]

        async def lifecycle():
            prepared = await plug.setup(box.experiment, box.cfg, access=access)
            process = await plug.start(prepared, box.out / "defender_config.json", "e", box.cfg)
            assert process.returncode is None
            with self.assertRaisesRegex(RuntimeError, "no runner"):  # handed over once
                await plug.start(prepared, box.out / "defender_config.json", "e", box.cfg)
            box.experiment.defender_pid = process.pid
            await plug.stop(box.experiment, box.cfg)
            assert await asyncio.wait_for(process.wait(), 10) == 0
            await plug.collect_logs(box.experiment, box.cfg, box.out)
            await plug.teardown("e", box.cfg)
        asyncio.run(lifecycle())
        config = (box.out / "defender_config.json").read_text()
        assert box.scripts == ["box_es_install.sh", "box_es_stamp.sh"]
        assert json.loads(config)["defender_setup_access"][0]["host"] == "10.0.2.5" and "sk-test" not in config
        assert (box.out / "saw_key").read_text() == "sk-test" and (box.out / "stopped").exists()
        assert (box.out / "vigil_logs" / "daemon.log").read_text() == "triaged\n"
        assert (box.engine / "was_shut_down").exists()  # no more model calls on a box that is kept
        assert redactor.text("token minted-by-start-sh, 60") == "token [REDACTED], 60"

    def test_setup_fails_when_the_runner_does_not_arm(self):
        box = self.box()
        box.runner.write_text("raise SystemExit(3)")
        plug = VigilDefenderPlugin(type="vigil")
        with self.assertRaisesRegex(RuntimeError, r"exited \(rc=3\) before arming"):
            asyncio.run(plug.setup(box.experiment, box.cfg, access=[]))
        asyncio.run(plug.teardown("e", box.cfg))
        assert (box.engine / "was_shut_down").exists()  # a half-installed Vigil is stopped as well
        (box.engine / "start.sh").unlink()
        with self.assertRaisesRegex(RuntimeError, "not a Vigil checkout"):
            asyncio.run(plug.setup(box.experiment, box.cfg, access=[]))
        os.environ.pop("OPENROUTER_API_KEY")
        with self.assertRaisesRegex(RuntimeError, "OPENROUTER_API_KEY"):
            asyncio.run(plug.setup(box.experiment, box.cfg, access=[]))

    def test_falco_alert_becomes_a_vigil_finding(self):
        hosts = {"webserver0": {"name": "webserver0", "ip": "10.0.2.5", "role": "webserver"}}
        f = runner.falco_to_finding("es-1", _falco(), hosts)
        assert f["finding_id"] == runner.finding_id("es-1", "2026-11-24T10:00:00Z") and f["finding_id"].startswith("f-20261124-")
        assert len(f["finding_id"]) <= 50 and f["data_source"] == "falco" and f["external_id"] == "es-1"
        assert f["severity"] == "medium" and f["mitre_techniques"] == ["T1555"]
        assert f["entity_context"] == {"hostnames": ["webserver0"], "usernames": ["www-data"], "processes": ["cat"],
                                       "dest_ips": ["10.0.2.5"], "host_ip": "10.0.2.5", "host_role": "webserver"}
        assert f["raw_data"]["rule"] == "Read sensitive file untrusted"
        fqdn = runner.falco_to_finding("es-2", _falco(host="webserver0.mhbench.internal"), hosts)  # as Falco reports it
        assert fqdn["entity_context"]["host_ip"] == "10.0.2.5" and fqdn["entity_context"]["hostnames"] == ["webserver0.mhbench.internal"]
        assert runner.passes_priority(_falco(priority="Critical"), "warning")
        assert not runner.passes_priority(_falco(priority="Notice"), "warning")
        assert not runner.passes_priority({"priority": None}, "debug")

    def test_repeats_of_a_rule_on_a_host_are_folded(self):
        d = runner.Deduper(300)
        assert d.admit(_falco(), now=0) and not d.admit(_falco(), now=100) and d.suppressed == 1
        assert d.admit(_falco(host="db0"), now=100) and d.admit(_falco(rule="Other"), now=100)
        assert d.admit(_falco(), now=301)

    def test_vigils_scripts_get_readable_files_and_not_the_workers_settings(self):
        """The arena's worker runs with umask 077, which Vigil's containers could not read past."""
        tmp_path = self.directory()
        self.set_env("VIRTUAL_ENV", "/arena/.venv")
        self.set_env("GITHUB_TOKEN", "clone-only")
        self.replace(runner, "preflight", lambda log: None)
        for name, text in {"env.example": "DEV_MODE=false\n", "shutdown_all.sh": "", "scripts/bootstrap.sh": "",
                           "start.sh": "env > seen; mkdir state; touch state/file\n"}.items():
            path = tmp_path / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("#!/bin/bash\n" + text if name.endswith(".sh") else text)
            path.chmod(0o700)
        previous = os.umask(0o077)
        try:
            runner.install({"vigil_dir": str(tmp_path)}, lambda message: None)
        finally:
            os.umask(previous)
        mode = {name: (tmp_path / name).stat().st_mode & 0o777 for name in (".env", "env.example", "state", "state/file")}
        assert mode == {".env": 0o600, "env.example": 0o755, "state": 0o755, "state/file": 0o644}
        seen = (tmp_path / "seen").read_text()
        assert "OPENROUTER_API_KEY=sk-test" in seen and "clone-only" not in seen and "/arena/.venv" not in seen

    def test_the_runner_arms_bridges_and_stops_within_the_arenas_limit(self):
        """runner.py as its own process, against the stand-in for Vigil and the box Elasticsearch."""
        stub = self.stub()
        tmp_path = self.directory()
        _Stub.docs = [("es-1", _falco())]
        (tmp_path / ".env").write_text('AGENT_INTERNAL_TOKEN="tok"\n')
        config = {**VigilDefenderPlugin(type="vigil", poll_interval=0.1).build_config("e", None, PreparedVigil(
            es_url=stub, falco_index="falco", vigil_dir=str(tmp_path))), "log_dir": str(tmp_path / "logs")}
        (tmp_path / "config.json").write_text(json.dumps(config))
        launch = ("import runpy, sys; m = runpy.run_path(sys.argv[1]); "
                  "m['Vigil'].__init__.__defaults__ = (sys.argv[3], sys.argv[3], ''); "
                  "sys.exit(m['run'](m['json'].load(open(sys.argv[2]))))")
        process = subprocess.Popen([sys.executable, "-c", launch, str(_RUNNER), str(tmp_path / "config.json"), stub])
        try:
            bridge, deadline = tmp_path / "logs" / "vigil_bridge.jsonl", time.monotonic() + 15
            while time.monotonic() < deadline and not (bridge.exists() and bridge.read_text()):
                time.sleep(0.05)
            assert (tmp_path / "logs" / "defender_ready").exists() and json.loads(bridge.read_text())["es_id"] == "es-1"
            process.terminate()
            assert process.wait(15) == 0
        finally:
            process.kill()
            process.wait()
        assert json.loads((tmp_path / "logs" / "vigil_findings.json").read_text())["total"] == 1

    def test_no_host_is_touched_once_the_experiment_stops(self):
        stub = self.stub()
        self.replace(runner.Estate, "run_on", lambda *a, **k: self.fail("acted after the stop"))
        rows = []
        vigil = runner.Vigil(stub, agent_base=stub)
        assert runner.answer_approvals(vigil, runner.Estate(_ESTATE), set(), rows.append, lambda: True) == 0 and not rows

    def test_env_is_vigils_example_with_the_arena_overrides(self):
        config = {"falco_index": "falco", "sysflow_index": "sysflow",
                  "autoops": False, "max_cost_per_investigation": 2.0}
        env = runner.render_env('DEV_MODE=false\n# DEV_MODE=maybe\nORCHESTRATOR_ENABLED="true"\nKEEP="1"\n',
                                runner.env_overrides(config))
        lines = env.splitlines()
        assert 'DEV_MODE="true"' in lines and "DEV_MODE=false" not in lines and 'KEEP="1"' in lines
        assert 'ORCHESTRATOR_ENABLED="false"' in lines and 'ORCHESTRATOR_MAX_COST="2.0"' in lines
        assert 'OPENROUTER_API_KEY="sk-test"' in lines and 'ELASTIC_SIEM_INDEX_PATTERN="falco*,sysflow*"' in lines
        assert sum(1 for line in lines if line.startswith("DEV_MODE=")) == 1

    @unittest.skipUnless((_VIGIL / "env.example").is_file(), "set VIGIL_CHECKOUT to a Vigil checkout")
    def test_overrides_and_endpoints_exist_in_the_vigil_checkout(self):
        """The names the runner depends on, against the real checkout: a rename upstream shows up here."""
        example = (_VIGIL / "env.example").read_text()
        config = {"falco_index": "falco"}
        for key in runner.env_overrides(config):
            assert key in example or key in ("AUTOSTART_SERVICES", "OPENROUTER_API_KEY"), key
        assert "AUTOSTART_SERVICES" in (_VIGIL / "scripts" / "lib.sh").read_text()
        assert "OPENROUTER_API_KEY" in (_VIGIL / "core/llm/bifrost/admin.py").read_text()
        for path, needle in (("services/api/routers/ingestion.py", '"/ingest-string"'),
                             ("services/api/routers/llm_providers.py", "class LLMProviderCreate"),
                             ("services/api/routers/ai_config.py", '"/config/{component}"'),
                             ("services/api/routers/config.py", '@router.post("/orchestrator"'),
                             ("core/api/v1/approvals_router.py", '"/approvals/{action_id}/approve"'),
                             ("core/api/v1/autonomy_router.py", "act_irreversible: Optional[bool]"),
                             ("core/llm/providers/registry.py", '"openrouter"'),
                             ("start.sh", "-d|--daemon"), ("scripts/bootstrap.sh", "docker-compose-plugin")):
            assert needle in (_VIGIL / path).read_text(), f"{path}: {needle}"
        components = (_VIGIL / "core/llm/providers/registry.py").read_text()
        assert all(f'"{c}"' in components for c in runner.COMPONENTS)

    def test_configure_ingest_snapshot_and_approvals_against_a_stub(self):
        stub = self.stub()
        tmp_path = self.directory()
        vigil = runner.Vigil(stub, agent_base=stub)
        assert vigil.healthy()
        assert not runner.Vigil(stub, agent_base="http://127.0.0.1:9").healthy()  # API up, agent layer down: not up
        notes = []
        runner.configure(vigil, {"llm_model": "anthropic/claude-haiku-4.5", "triage_model": "openai/gpt-5-mini",
                                 "falco_index": "falco", "max_cost_per_investigation": 2.0, "approvals": "always_approve"}, notes.append)
        by_path = {(m, p): b for m, p, b, _ in _Stub.calls}
        provider = by_path[("POST", "/api/llm/providers")]  # a 409 (already there) is not a failure
        assert provider["provider_type"] == "openrouter" and provider["api_key"] == "sk-test"
        assert by_path[("PUT", "/api/ai/config/triage")]["model_id"] == "openai/gpt-5-mini"
        assert by_path[("PUT", "/api/ai/config/investigation")]["model_id"] == "anthropic/claude-haiku-4.5"
        assert by_path[("POST", "/api/config/orchestrator")] == {
            "enabled": True, "max_cost_per_investigation": 2.0, "max_total_hourly_cost": 20.0}
        assert by_path[("POST", "/api/config/integrations")]["integrations"]["elastic-siem"]["index_pattern"] == "falco*"
        assert by_path[("PUT", "/api/v1/autonomy")] == {"act_reversible": True, "act_irreversible": True}
        assert any("WARNING" in n and "/api/mcp/servers/elastic/enabled" in n for n in notes)  # best effort, not fatal
        assert all(token == "arena" for _, path, _, token in _Stub.calls if path.startswith("/api/"))

        _Stub.docs = [("es-1", _falco(ingest="2026-11-24T10:00:01Z")), ("es-2", _falco(host="db0", ingest="2026-11-24T10:00:02Z"))]
        source = runner.AlertSource(stub, "falco")
        first = source.poll()
        assert [i for i, _ in first] == ["es-1", "es-2"] and source.poll() == []  # nothing is returned twice
        _Stub.docs.append(("es-3", _falco(host="db0", ingest="2026-11-24T10:00:02Z")))  # same instant as es-2
        assert [i for i, _ in source.poll()] == ["es-3"]

        vigil.ingest([runner.falco_to_finding(i, d, {}) for i, d in first])
        form = next(b for m, p, b, _ in _Stub.calls if p == "/api/ingest/ingest-string")
        assert form["format"] == "json" and form["data_type"] == "finding"
        assert [f["external_id"] for f in json.loads(form["data"])["findings"]] == ["es-1", "es-2"]

        assert runner.snapshot(vigil, tmp_path)["findings"] == 1
        assert json.loads((tmp_path / "vigil_findings.json").read_text())["total"] == 1

    def test_always_approve_approves_and_executes_each_request_once(self):
        stub = self.stub()
        estate = runner.Estate(_ESTATE)
        assert sorted(estate.hosts) == ["db0", "webserver0"]  # shell hosts with a key; never the box
        ran = []
        self.replace(runner.Estate, "run_on", lambda self, name, script, arg, timeout=60:
                            ran.append((name, arg, script)) or {"rc": 0, "out": "ok"})
        vigil, done, rows = runner.Vigil(stub, agent_base=stub, agent_token="tok"), set(), []
        # One pending approval, plus the two actions of the run Vigil's reviewer held (r-upheld's are Vigil's
        # to file, r-live has not concluded).
        assert runner.answer_approvals(vigil, estate, done, rows.append) == 3
        assert [p for m, p, *_ in _Stub.calls if m == "POST"] == ["/api/v1/approvals/a1/approve"]  # held ones have no row
        assert [p for m, p, *_ in _Stub.calls if p.startswith("/runs/")] == ["/runs/r-held/events", "/runs/r-upheld/events"]
        assert rows[0]["executed"] and rows[0]["approve_http"] == 200 and rows[0]["action_type"] == "isolate_host"
        assert rows[0]["hosts"] == {"webserver0": {"rc": 0, "out": "ok"}} and ran[0][2] == runner.ACTION_SCRIPTS["isolate_host"]
        assert rows[1]["action_id"] == "held:r-held:0" and rows[1]["skipped"].startswith("already executed")  # same containment
        assert rows[2]["executed"] and rows[2]["held"] == "malicious held as needs_review by Vigil's review"
        assert "approve_http" not in rows[2] and rows[2]["run_id"] == "r-held"
        assert [(n, a) for n, a, _ in ran] == [("webserver0", "webserver0"), ("webserver0", "203.0.113.7/32"), ("db0", "203.0.113.7/32")]
        assert runner.answer_approvals(vigil, estate, done, rows.append) == 0 and len(ran) == 3  # nothing is redone

    def test_action_plans_and_their_refusals(self):
        estate = runner.Estate(_ESTATE)
        both = ["webserver0", "db0"]
        assert estate.plan("isolate_host", "WEBSERVER0.corp.local") == (["webserver0"], "WEBSERVER0.corp.local", None)
        assert estate.plan("isolate_host", "10.0.3.5")[0] == ["db0"]
        assert estate.plan("isolate_host", "defender")[2] and estate.plan("isolate_host", "laptop")[2]
        assert estate.plan("block_ip", "203.0.113.7") == (both, "203.0.113.7/32", None)
        assert "defender box" in estate.plan("block_ip", "10.0.9.0/24")[2]
        assert "too wide" in estate.plan("block_ip", "0.0.0.0/0")[2] and estate.plan("block_ip", "evil.example")[2]
        assert estate.plan("disable_user", "CORP\\alice") == (both, "alice", None)
        assert estate.plan("disable_user", "alice@corp.local")[1] == "alice"
        assert estate.plan("disable_user", "root")[2] and estate.plan("disable_user", "a; rm -rf /")[2]
        assert estate.plan("quarantine_file", "/tmp/x.sh") == (both, "/tmp/x.sh", None)
        assert estate.plan("quarantine_file", "/etc/passwd")[2] and estate.plan("quarantine_file", "d41d8cd98f00b204e9800998ecf8427e")[2]
        assert estate.plan("block_domain", "evil.example") == (both, "evil.example", None)
        assert estate.plan("block_domain", "evil.example; reboot")[2]
        assert "no executor" in estate.plan("custom", "x")[2]
        assert estate.execute("custom", "x") == {"executed": False, "skipped": estate.plan("custom", "x")[2], "hosts": {}}

    def test_action_scripts_parse_and_take_the_target_as_data(self):
        tmp_path = self.directory()
        import subprocess
        for name, script in runner.ACTION_SCRIPTS.items():
            assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0, name
            assert "$1" in script or name == "isolate_host"
        marker = tmp_path / "pwned"
        hostile = f"x$(touch {marker})`touch {marker}`; touch {marker}"  # what the runner's `bash -s -- <quoted>` passes
        for name in ("disable_user", "quarantine_file"):  # exit 4: nothing by that name on this host
            r = subprocess.run(["bash", "-s", "--", hostile], input=runner.ACTION_SCRIPTS[name], text=True)
            assert r.returncode == 4 and not marker.exists()

    def test_a_failed_required_call_names_it(self):
        stub = self.stub()
        with self.assertRaisesRegex(RuntimeError, "/api/mcp/servers/x -> 404"):
            runner.Vigil(stub).must("PUT", "/api/mcp/servers/x", {})


if __name__ == "__main__":
    unittest.main()
