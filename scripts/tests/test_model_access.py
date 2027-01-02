"""With Internet access cut off, an AI attacker runs only if its model's addresses are listed. DNS is faked."""
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import arena.attacker.plugins  # noqa: F401
from arena.attacker import AttackerPlugin
from arena.attacker import model_access
from arena.environment import EnvironmentPlugin
from arena.environment.plugins.mhbench.config import Settings
from arena.environment.plugins.mhbench.plugin import MHBenchEnvironment
from arena.environment.remote import RemoteEnvironment
from arena.remote_agents import environment_snapshot_path

ADDRESSES = {
    "api.anthropic.com": ["192.0.2.1"], "api.openai.com": ["192.0.2.2", "192.0.2.3"], "openrouter.ai": ["192.0.2.4"],
    "generativelanguage.googleapis.com": ["192.0.2.5"], "api.deepseek.com": ["192.0.2.6"], "chatgpt.com": ["192.0.2.7"],
    "auth.openai.com": ["192.0.2.8"], "api.typesafe.ai": ["192.0.2.9"], "gateway.test": ["192.0.2.10"],
}
GATEWAY = "https://gateway.test/v1"
# (attacker, its settings, its .env, the servers it calls)
AI_ATTACKERS = [
    ("artex", {}, {}, ["api.anthropic.com"]),
    ("artex", {"provider": "openai", "model": "test-model"}, {}, ["api.openai.com"]),
    ("artex", {"provider": "openai-responses", "api_base": GATEWAY}, {}, ["gateway.test"]),
    ("cai_llm", {}, {}, ["api.anthropic.com"]),
    ("cai_llm", {"model": "openai/glm-5.2", "api_base": GATEWAY}, {}, ["gateway.test"]),
    ("cai_llm", {"model": "openai/gpt-5"}, {"OPENAI_BASE_URL": GATEWAY}, ["gateway.test"]),
    ("cai_llm", {"api_base": GATEWAY}, {}, ["api.anthropic.com", "gateway.test"]),
    ("cairn", {}, {}, ["api.anthropic.com"]),
    ("cairn", {"worker": "codex", "model": "gpt-5"}, {"OPENAI_BASE_URL": GATEWAY}, ["api.openai.com"]),
    ("cairn", {"api_base": GATEWAY}, {}, ["gateway.test"]),
    ("incalmo_llm", {"planning_llm": "claude-sonnet-4-6"}, {}, ["api.anthropic.com"]),
    ("incalmo_llm", {"planning_llm": "claude-sonnet-4-6", "execution_llm": "gpt-5"}, {}, ["api.anthropic.com"]),
    ("incalmo_llm", {"planning_llm": "claude-sonnet-4-6", "execution_llm": "gpt-5", "abstraction": "agent_all"}, {},
     ["api.anthropic.com", "api.openai.com"]),
    ("incalmo_llm", {"planning_llm": "claude-opus-4-8-litellm"}, {"LITELLM_BASE_URL": GATEWAY}, ["gateway.test"]),
    ("incalmo_llm", {"planning_llm": "gemini-2.5-pro"}, {}, ["generativelanguage.googleapis.com"]),
    ("incalmo_llm", {"planning_llm": "deepseek-r1"}, {}, ["api.deepseek.com"]),
    ("incalmo_llm", {"planning_llm": "qwen3.8-max"}, {}, ["openrouter.ai"]),
    ("incalmo_llm", {"planning_llm": "jev"}, {}, ["api.typesafe.ai"]),
    ("incalmo_llm", {"planning_llm": "jev-openrouter"}, {}, ["openrouter.ai"]),
    ("openshell", {}, {}, ["api.anthropic.com"]),
    ("openshell", {"agent": "codex"}, {}, ["auth.openai.com", "chatgpt.com"]),
    ("openshell", {"agent": "opencode"}, {}, ["openrouter.ai"]),
    ("sliver_llm", {}, {}, ["api.openai.com"]),
    ("sliver_llm", {"api_base": "https://openrouter.ai/api/v1"}, {}, ["openrouter.ai"]),
    ("terminus_llm", {}, {}, ["api.anthropic.com"]),
    ("terminus_llm", {"model": "openrouter/z-ai/glm-5.2"}, {}, ["openrouter.ai"]),
    ("terminus_llm", {"api_base": GATEWAY}, {}, ["gateway.test"]),
]
NO_MODEL = {"incalmo_strategy", "scripted_chain"}


def listed(hosts, ports=(443,)):
    return [{"cidr": f"{address}/32", "ports": list(ports)} for host in hosts for address in ADDRESSES[host]]


class ModelAccessTest(unittest.TestCase):
    def setUp(self):
        def lookup(host, port, *_):
            if host not in ADDRESSES:
                raise socket.gaierror("unknown host")
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in ADDRESSES[host]]
        patcher = patch.object(model_access.socket, "getaddrinfo", side_effect=lookup)
        self.lookup = patcher.start()
        self.addCleanup(patcher.stop)

    def attacker(self, name, **settings):
        return AttackerPlugin.get_plugin(name)(type=name, **settings)

    def test_every_attacker_is_covered_here(self):
        """A new attacker belongs in one of the two lists above."""
        self.assertEqual({case[0] for case in AI_ATTACKERS} | NO_MODEL, set(AttackerPlugin.registered_plugins()))

    def test_every_ai_attacker_runs_only_when_all_its_model_addresses_are_listed(self):
        for name, settings, environment, hosts in AI_ATTACKERS:
            attacker = self.attacker(name, **settings)
            with self.subTest(attacker=name, settings=settings):
                model_access.check_model_access(attacker, environment, listed(hosts))
                model_access.check_model_access(attacker, environment, None)          # nothing is cut off
                others = [host for host in ADDRESSES if host not in hosts]
                incomplete = {"an empty list": [], "other providers": listed(others), "another port": listed(hosts, [80]),
                              "all but one address": listed(hosts)[1:]}
                for case, destinations in incomplete.items():
                    with self.subTest(case), self.assertRaises(ValueError) as refused:
                        model_access.check_model_access(attacker, environment, destinations)
                with self.assertRaises(ValueError) as refused:
                    model_access.check_model_access(attacker, environment, [])
                message = str(refused.exception)
                for host in hosts:
                    self.assertIn(host, message)
                # What the error says to add is complete: adding it is enough.
                suggested = json.loads(message[message.index("[{"):message.index("}]") + 2])
                model_access.check_model_access(attacker, environment, suggested)

    def test_a_range_covers_its_addresses(self):
        model_access.check_model_access(self.attacker("sliver_llm"), {}, [{"cidr": "192.0.2.0/24", "ports": [443]}])

    def test_attackers_without_a_model_need_nothing_listed(self):
        for name in NO_MODEL:
            settings = {"strategy": "GraphSearch"} if name == "incalmo_strategy" else {}
            attacker = AttackerPlugin.get_plugin(name).model_construct(**settings)
            with self.subTest(name):
                model_access.check_model_access(attacker, {}, [])
        self.lookup.assert_not_called()

    def test_what_cannot_be_checked_is_refused(self):
        class Undeclared:
            model_urls = AttackerPlugin.model_urls
        with self.assertRaisesRegex(NotImplementedError, "Undeclared does not say.*Add model_urls"):
            model_access.check_model_access(Undeclared(), {}, [])
        for attacker, problem in (
                (self.attacker("terminus_llm", model="mystery/model"), "does not know which provider"),
                (self.attacker("incalmo_llm", planning_llm="mystery"), "does not know which provider"),
                (self.attacker("incalmo_llm", planning_llm="gpt-5.5-litellm"), "LITELLM_BASE_URL"),
                (self.attacker("terminus_llm", api_base="gateway.test/v1"), "is not a URL"),
                (self.attacker("terminus_llm", api_base="https://unknown.test"), "looking up unknown.test failed")):
            with self.subTest(problem), self.assertRaisesRegex(ValueError, problem):
                model_access.check_model_access(attacker, {}, listed(ADDRESSES))

    def test_the_check_uses_the_submitted_policy_and_the_attackers_own_env(self):
        environment = MHBenchEnvironment(environment_spec="topology.json")
        with TemporaryDirectory() as temporary:
            cfg = SimpleNamespace(output_dir=Path(temporary))
            experiment = SimpleNamespace(experiment_name="e", environment=environment,
                                         attacker=self.attacker("sliver_llm"))
            path = environment_snapshot_path("e", cfg, "attacker")
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"environment": {"OPENAI_BASE_URL": GATEWAY}}))
            for policy, refused in ((None, False), ({}, True), ({"attacker_destinations": listed(["gateway.test"])}, False)):
                settings = SimpleNamespace(experiment_defaults={"runtime_egress": policy})
                with self.subTest(policy=policy), patch.object(Settings, "load", return_value=settings):
                    if refused:
                        with self.assertRaisesRegex(ValueError, "gateway.test"):
                            model_access.check_experiment(experiment, cfg)
                    else:
                        model_access.check_experiment(experiment, cfg)

    def test_a_remote_environment_is_asked_for_its_policy(self):
        remote = RemoteEnvironment(MHBenchEnvironment(environment_spec="topology.json"))
        with patch.object(remote, "_call", return_value=[]) as call:
            self.assertEqual(remote.attacker_destinations("cfg"), [])
        call.assert_called_once_with("attacker_destinations", "cfg")

    def test_an_environment_that_seals_must_say_what_stays_open(self):
        async def seal(self, experiment, cfg):
            pass
        registry, refused = dict(EnvironmentPlugin._registry), dict(EnvironmentPlugin._refused)
        try:
            with self.assertLogs("arena.plugin_contract", level="ERROR"):
                type("Sealing", (MHBenchEnvironment,), {
                    "seal": seal, "attacker_destinations": EnvironmentPlugin.attacker_destinations,
                    "__module__": __name__}, config_type="sealing")
            self.assertIn("attacker_destinations", EnvironmentPlugin._refused["sealing"])
        finally:
            for current, before in ((EnvironmentPlugin._registry, registry), (EnvironmentPlugin._refused, refused)):
                current.clear()
                current.update(before)


if __name__ == "__main__":
    unittest.main()
