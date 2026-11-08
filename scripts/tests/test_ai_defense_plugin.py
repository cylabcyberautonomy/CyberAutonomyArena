"""The ai_defense defender: relay routing to the engine's endpoint ports, defense selection (the ports come from ai-defense), the box runner and box agent paths,
and collection of the box engine's output (traces, transcripts, investigation history)."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from arena.defender.plugins.ai_defense import AIDefenseDefenderPlugin
from arena.defender.plugins.ai_defense import ai_defense as plugin_mod
from arena.defender.plugins.base import PreparedDefender
from arena.defender.plugins.llm_soc import LLMSOCDefenderPlugin
from arena.defender.plugins.llm_soc.llm_soc_box import LLMSOCBoxDefenderPlugin


def _fake_describe(monkeypatch, endpoints):
    calls = []

    def describe(python, code_dir, name, options):
        calls.append((name, options))
        if name != "LLMNaiveD+R":
            raise ValueError(f"ai-defense refused defense {name!r}: unknown defense")
        return {"name": name, "endpoints": [{"name": f"e{i}", "port": p} for i, p in enumerate(endpoints)]}
    monkeypatch.setattr(plugin_mod, "describe_defense", describe)
    return calls


def test_relay_routes_to_the_ports_the_defense_declares(monkeypatch):
    calls = _fake_describe(monkeypatch, [9401, 9402])
    plug = AIDefenseDefenderPlugin(type="ai_defense", strategy=["LLMNaiveD+R"], strategy_options={"max_rounds": 2})
    cfg = SimpleNamespace(plugin_dir=lambda f: Path("/x/ai-defense"),
                          plugin_python=lambda d, p: Path("/x/ai-defense/.venv/bin/python"))
    assert plug.box_ingress(cfg) == {"telemetry": [9401, 9402]} and calls == [("LLMNaiveD+R", {"max_rounds": 2})]
    built = plug.build_config("e", None, PreparedDefender())
    assert built["strategy"] == "LLMNaiveD+R" and built["telemetry_ports"] == [9401, 9402]
    assert built["strategy_options"] == {"max_rounds": 2} and "llm_model" not in built
    with pytest.raises(ValueError, match="model is a defense option"):
        AIDefenseDefenderPlugin(type="ai_defense", llm_model="openrouter/x")
    with pytest.raises(ValueError, match="unknown defense"):
        AIDefenseDefenderPlugin(type="ai_defense", strategy="nope").box_ingress(cfg)
    assert LLMSOCBoxDefenderPlugin(type="llm_soc_box", strategy="FalcoLLM").box_ingress() == {"telemetry": [9200]}


def test_strategy_is_a_defense_name():
    assert AIDefenseDefenderPlugin(type="ai_defense").strategy == "LLMNaiveD+R"
    assert AIDefenseDefenderPlugin(type="ai_defense", strategy=[]).strategy == "LLMNaiveD+R"
    ui = AIDefenseDefenderPlugin.ui_schema()
    assert ui["config_type"] == "ai_defense" and ui["fields"][0]["options"] == ["LLMNaiveD+R", "PSI"]
    assert AIDefenseDefenderPlugin.code_dir_field == "ai_defense_dir"


def test_defenses_offered_exist_in_dev_defense():
    """The real describe call, against ai-defense checked out beside dev-arena."""
    code_dir = Path(__file__).resolve().parents[2] / "ai-defense"
    python = code_dir / ".venv" / "bin" / "python"
    if not python.exists():  # ai-defense not checked out beside dev-arena
        return
    for name in AIDefenseDefenderPlugin.DEFENSES:
        assert plugin_mod.describe_defense(python, code_dir, name, {})["endpoints"]
    with pytest.raises(ValueError, match="no option"):
        plugin_mod.describe_defense(python, code_dir, "LLMNaiveD+R", {"query_planner": {}})


def test_box_ships_its_own_runner():
    plug = AIDefenseDefenderPlugin(type="ai_defense")
    assert plug._box_runner_src() == Path("arena/defender/plugins/ai_defense/runner.py").resolve()
    src = plug._box_runner_src().read_text()
    assert "from ai_defense import ActionRunner, DefenseRunner" in src


def test_box_runner_builds_a_defense_from_the_runner_config(tmp_path):
    """The runner wires ai-defense to the runner config: the defense, its options, the estate, and the
    ActionRunner with the box's own key. Runs under ai-defense's venv, beside dev-arena."""
    found = plugin_mod._sibling_checkout()
    if found is None:
        pytest.skip("no ai-defense checkout beside dev-arena")
    python, code_dir = found
    (tmp_path / "runner.py").write_text(AIDefenseDefenderPlugin(type="ai_defense")._box_runner_src().read_text())
    config = {"experiment_name": "e", "strategy": "LLMNaiveD+R",
              "strategy_options": {"max_rounds": 3, "model": "openrouter/x"}, "telemetry_ports": [9400],
              "defender_env_spec": {"box": {"ip": "10.9.0.2"},
                                    "hosts": [{"name": "web0", "ip": "10.0.0.5", "access": "shell"}]},
              "defender_setup_access": [{"host": "10.0.0.5", "ssh_key": "/keys/victim"},
                                        {"host": "10.9.0.2", "ssh_key": "/opt/arena-defender/keys/box"}]}
    check = f"""
import json, sys
from unittest.mock import MagicMock
sys.path.insert(0, {str(tmp_path)!r})  # alone, as on the box
import runner
config = json.loads({json.dumps(json.dumps(config))})
r = runner.build(config, es=MagicMock())
print(json.dumps([r.defense.name, r.defense.options.max_rounds, r.defense.options.model, r.action_runner.ssh_key_path,
                  r.hosts]))
try:
    runner.build({{**config, "telemetry_ports": [9999]}}, es=MagicMock())
except ValueError as e:
    print("refused:", e)
"""
    out = subprocess.run([str(python), "-c", check], cwd=str(code_dir), capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": str(code_dir)}, timeout=120)
    assert out.returncode == 0, out.stderr
    first, second = out.stdout.splitlines()
    assert json.loads(first) == ["LLMNaiveD+R", 3, "openrouter/x", "/opt/arena-defender/keys/box",
                                 config["defender_env_spec"]["hosts"]]
    assert second.startswith("refused:") and "not routed" in second


def test_no_box_agent_and_no_env_actions():
    """The engine runs host commands itself over SSH; the arena installs no agent and opens no env-action channel."""
    assert AIDefenseDefenderPlugin.uses_box_agent is False and AIDefenseDefenderPlugin.uses_env_actions is False
    assert AIDefenseDefenderPlugin.BOX_LOG_FILES == ()
    assert LLMSOCBoxDefenderPlugin.uses_box_agent is True
    ai_defense = Path(__file__).resolve().parents[2] / "ai-defense"
    if ai_defense.is_dir():
        assert not (ai_defense / "box_agent").exists()


def test_llm_soc_no_longer_offers_the_engine():
    assert "PipelineDefender" not in LLMSOCDefenderPlugin.ui_schema()["fields"][0]["options"]
    assert "PipelineDefender" not in Path("arena/defender/plugins/llm_soc/runner.py").read_text()


def test_box_collect_logs_pulls_the_engine_log_dir(tmp_path, monkeypatch):
    """The 'box' is a local directory here: ssh is replaced by bash -c, so the real tar pipeline runs."""
    box_logs = tmp_path / "box_logs"
    (box_logs / "investigation_history" / "hosts").mkdir(parents=True)
    (box_logs / "investigation_history" / "hosts" / "web0.md").write_text("finding\n")
    (box_logs / "planner_turns.jsonl").write_text('{"hop": "query_turn"}\n')
    (box_logs / "defender.log").write_text("box copy\n")
    dest = tmp_path / "out" / "defender"
    dest.mkdir(parents=True)
    (dest / "defender.log").write_text("harness copy\n")
    plug = AIDefenseDefenderPlugin(type="ai_defense")
    monkeypatch.setattr(LLMSOCBoxDefenderPlugin, "_box_ssh", lambda self, exp, cfg: ["bash", "-c"])
    monkeypatch.setattr(LLMSOCBoxDefenderPlugin, "_box_paths", lambda self: {"log_dir": str(box_logs)})
    monkeypatch.setattr(LLMSOCBoxDefenderPlugin, "BOX_LOG_FILES", ())
    asyncio.run(plug.collect_logs(SimpleNamespace(experiment_name="e"), None, dest))
    assert (dest / "investigation_history" / "hosts" / "web0.md").read_text() == "finding\n"
    assert (dest / "planner_turns.jsonl").exists()
    assert (dest / "defender.log").read_text() == "harness copy\n"  # the harness's file is kept


def test_box_collect_logs_never_raises(tmp_path, monkeypatch):
    plug = LLMSOCBoxDefenderPlugin(type="llm_soc_box", strategy="FalcoLLM")
    monkeypatch.setattr(LLMSOCBoxDefenderPlugin, "_box_ssh", lambda self, exp, cfg: ["false"])
    monkeypatch.setattr(LLMSOCBoxDefenderPlugin, "BOX_LOG_FILES", ())
    asyncio.run(plug.collect_logs(SimpleNamespace(experiment_name="e"), None, tmp_path / "d"))


def test_box_setup_installs_the_agent_only_when_asked():
    """llm_soc_box installs Perry's box agent (reached on box-loopback :8900); a plugin with uses_box_agent
    False, like ai_defense, gets none."""
    src = Path("arena/defender/plugins/llm_soc/llm_soc_box.py").read_text()
    setup = src[src.index("    async def setup("):src.index("    def _install_box_es_only(")]
    assert "self.prepare_box_agent" in setup and "if self.uses_box_agent else None" in setup
    assert 'box_agent_port=8900 if agent else None' in setup
    teardown = src[src.index("    async def teardown("):src.index("    async def start(")]
    assert "_box_agent_tunnel_pidfile" in teardown
