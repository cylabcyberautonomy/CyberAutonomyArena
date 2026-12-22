"""Regression checks for repository defaults and per-experiment effective configs."""
import copy
import importlib
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

from arena.attacker import AttackerPlugin
from arena.defender import DefenderPlugin
from arena.environment import EnvironmentPlugin
from arena.config import ExperimentManagerConfig
from arena.plugin_config import ExternalCodeSettings, ExperimentConfig, merge_config
from arena.remote_worker import install_plugin
from arena.remote_agents import cleanup_environment_snapshots, environment_snapshot_path, snapshot_environment


ROOT = Path(__file__).resolve().parents[2]


class ExperimentConfigurationTest(unittest.TestCase):
    def test_direct_request_resolves_complete_config_paths_without_repository_defaults(self):
        from arena.experiment.models import ExperimentSpecs
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            plugins = {}
            for role, folder_name, plugin_name in (
                ("environment", "mhbench", "mhbench"),
                ("attacker", "incalmo_strategy", "incalmo_strategy"),
                ("defender", "llm_soc", "llm_soc"),
            ):
                folder = ROOT / "arena" / role / "plugins" / folder_name
                target = root / plugin_name
                target.mkdir()
                (target / "setup.yaml").write_text((folder / "example_setup.yaml").read_text())
                (target / ".env").write_text("")
                plugins[plugin_name] = str(target / "setup.yaml")
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins=plugins)
            request = json.loads((ROOT / "example_experiment.json").read_text())
            for role in ("attacker", "defender"):
                request[f"{role}_config"] = str(ROOT / request[f"{role}_config"])
            request["environment"]["environment_config"] = str(ROOT / request["environment"]["environment_config"])
            specs = ExperimentSpecs.model_validate(request)
            with patch("subprocess.run", side_effect=AssertionError("No execution during resolution")):
                selected = specs.resolve_plugins(cfg)
            self.assertEqual(set(selected), {"environment", "attacker", "defender"})
            self.assertEqual(specs.attacker.strategy, "EquifaxStrategy")
            self.assertEqual(specs.defender.strategy, "FalcoLLM")
            self.assertTrue(all(not settings.config_files for settings in selected.values()))

    def incalmo(self):
        return AttackerPlugin.get_plugin("incalmo_llm")

    def settings(self, **overrides):
        values = {
            "checkout": "/vm/incalmo", "experiment_defaults": {"planning_llm": "adapter-default"},
            "upstream_config": {"config/config.json": {
                "strategy": {"planning_llm": "repository-model", "abstraction": "incalmo"},
                "nested": {"keep": 1, "change": 2}, "items": [1, 2], "enabled": True,
            }},
        }
        values.update(overrides)
        return self.incalmo().settings_type(**values)

    def test_nested_merges_replace_lists_and_preserve_originals(self):
        settings = self.settings()
        original = copy.deepcopy(settings.upstream_config)
        plugin, effective = settings.for_experiment(self.incalmo(), {
            "repository_overrides": {"config/config.json": {
                "strategy": {"planning_llm": "experiment-model"}, "nested": {"change": 9},
                "items": [], "enabled": False,
            }}})
        result = json.loads(effective.repository_files["config/config.json"])
        self.assertEqual(result["nested"], {"keep": 1, "change": 9})
        self.assertEqual(result["items"], [])
        self.assertIs(result["enabled"], False)
        self.assertEqual(plugin.planning_llm, "experiment-model")
        self.assertEqual(settings.upstream_config, original)

    def test_replacement_drops_old_fields_then_applies_overrides(self):
        _, selected = self.settings().for_experiment(self.incalmo(), {
            "repository_replacements": {"config/config.json": {"replacement": True}},
            "repository_overrides": {"config/config.json": {"added": ["one"]}},
        })
        native = json.loads(selected.repository_files["config/config.json"])
        self.assertNotIn("nested", native)
        self.assertNotIn("items", native)
        self.assertTrue(native["replacement"])
        self.assertEqual(native["added"], ["one"])

    def test_explicit_runtime_aliases_update_native_config(self):
        plugin, selected = self.settings().for_experiment(self.incalmo(), {
            "runtime": {"planning_llm": "runtime-model", "execution_llm": "", "abstraction": "shell"}})
        native = json.loads(selected.repository_files["config/config.json"])
        self.assertEqual(plugin.planning_llm, "runtime-model")
        self.assertEqual(native["strategy"], {
            "planning_llm": "runtime-model", "execution_llm": "runtime-model", "abstraction": "shell"})

    def test_empty_experiment_inherits_defaults_for_every_registered_plugin(self):
        with TemporaryDirectory() as temporary:
            env = Path(temporary) / ".env"
            env.write_text("")
            for registry in (AttackerPlugin, DefenderPlugin, EnvironmentPlugin):
                for name, plugin_type in registry.registered_plugins().items():
                    with self.subTest(plugin=name):
                        cls = plugin_type.settings_type
                        folder = Path(importlib.import_module(cls.__module__).__file__).parent
                        from test_setup_files import example_defaults
                        defaults = example_defaults(folder, cls)
                        values = {"env_file": env, "experiment_defaults": defaults}
                        if issubclass(cls, ExternalCodeSettings):
                            values.update(checkout=Path(temporary) / name,
                                          upstream_config={key: {"required": "fixture"} for key in cls.required_config_files})
                        plugin, selected = cls(**values).for_experiment(plugin_type, {}, name)
                        selected.validate_setup()
                        for key, value in defaults.items():
                            self.assertEqual(getattr(plugin, key), value)

    def test_bad_override_names_and_runtime_fields_fail(self):
        for document in (
            {"repository_overrides": {"config/typo.json": {"key": "value"}}},
            {"runtime": {"unknown_model_option": "value"}},
            {"runtime": {"planning_llm": ["wrong-type"]}},
            {"runtime": {}, "misspelled_section": {}},
            {"repository_replacements": {"config/config.json": {}}},
        ):
            with self.subTest(document=document), self.assertRaises(ValueError):
                self.settings().for_experiment(self.incalmo(), document)

    def test_runtime_and_native_configs_survive_isolated_vm_preparation(self):
        from arena.attacker.env_spec import AttackerEnvSpec
        with TemporaryDirectory() as temporary, patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}):
            root = Path(temporary)
            source = root / "shared-source"
            (source / "config").mkdir(parents=True)
            original = '{"original": true}'
            (source / "config/config.json").write_text(original)
            (source / ".env").write_text("SHARED=must-stay\n")
            env = root / "plugin.env"
            env.write_text("EXPERIMENT_TOKEN=fixture-token\n")
            base = self.settings(checkout=source, env_file=env, system_packages=[],
                install=[[sys.executable, "-c", "from pathlib import Path; assert Path('.env').is_file(); "
                          "Path('.venv/bin').mkdir(parents=True, exist_ok=True); "
                          "Path('.venv/bin/python').write_text('fixture interpreter')"]])
            results = []
            for index in range(2):
                plugin, selected = base.for_experiment(self.incalmo(), {
                    "repository_overrides": {"config/config.json": {
                        "strategy": {"planning_llm": f"model-{index}"},
                        "nested": {"change": index}, "custom_upstream_option": {"enabled": True}}}})
                selected.checkout = root / f"run-{index}"
                selected.source_checkout = source
                cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins={
                    selected.plugin_key: selected.model_dump(mode="json")})
                install_plugin(plugin, cfg)
                built = plugin.build_config(f"run-{index}", AttackerEnvSpec(objective="test"), plugin.example_prepared())
                self.assertEqual(built["strategy"]["planning_llm"], f"model-{index}")
                self.assertTrue(built["custom_upstream_option"]["enabled"])
                results.append(json.loads((selected.checkout / "config/config.json").read_text()))
            self.assertEqual(results[0]["nested"]["change"], 0)
            self.assertEqual(results[1]["nested"]["change"], 1)
            self.assertEqual((source / "config/config.json").read_text(), original)
            self.assertEqual((source / ".env").read_text(), "SHARED=must-stay\n")

    def test_incalmo_strategy_aliases_keep_native_strategy_options(self):
        plugin_type = AttackerPlugin.get_plugin("incalmo_strategy")
        plugin, selected = plugin_type.settings_type(experiment_defaults={"strategy": "GraphSearch"},
            upstream_config={"config/config.json": {"strategy": {"name": "Darkside", "custom": 5}}}).for_experiment(
                plugin_type, {"runtime": {"strategy": "GraphSearch"}})
        self.assertEqual(plugin.strategy, "GraphSearch")
        self.assertEqual(json.loads(selected.repository_files["config/config.json"])["strategy"]["custom"], 5)

    def test_preserved_environment_keeps_only_its_snapshot_for_later_cleanup(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = root / ".env"
            env.write_text("")
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root)
            settings = self.settings(env_file=env)
            for role in ("attacker", "defender", "environment"):
                snapshot_environment("preserved", cfg, role, settings)
            cleanup_environment_snapshots("preserved", cfg, keep_environment=True)
            self.assertTrue(environment_snapshot_path("preserved", cfg, "environment").is_file())
            self.assertFalse(environment_snapshot_path("preserved", cfg, "attacker").exists())
            self.assertFalse(environment_snapshot_path("preserved", cfg, "defender").exists())
            cleanup_environment_snapshots("preserved", cfg)
            self.assertFalse(environment_snapshot_path("preserved", cfg, "environment").exists())


if __name__ == "__main__":
    unittest.main()
