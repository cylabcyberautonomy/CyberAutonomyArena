"""Compose the concrete GCP scenario using local fixtures; no VM or cloud calls."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from hydra.core.global_hydra import GlobalHydra
import yaml

from arena import main
from arena.composition import HydraSubmission, compose_experiment
from arena.config import ExperimentManagerConfig
from arena.experiment import Registry
from arena.experiment.manager import ExperimentManager
from arena.remote_agents import environment_snapshot_path
from test_experiment_orchestration import request


ROOT = Path(__file__).resolve().parents[2]
SCENARIO = ROOT / "config/experiments/gcp_equifax_small_reactive.yaml"


def scenario(root):
    """Inline composition exercises legacy merging separately from complete file selection."""
    source = root / "inline.yaml"
    source.write_text(yaml.safe_dump({
        "defaults": [{"environment": "mhbench"}, {"attacker": "incalmo_llm"}, {"defender": "deception"}, "_self_"],
        "experiment": {"experiment_name": "gcp_equifax_small_incalmo_reactive"},
        "environment": {"config": {"backend": "gcp"}, "arena_vars": {"environment_spec": "environments/instrumented/equifax_small_instrumented.json", "backend": {"gcp_relay_ip": "10.0.1.10"}}},
        "attacker": {"config": {"strategy": {"planning_llm": "claude-sonnet-4-6", "execution_llm": "claude-sonnet-4-6", "abstraction": "incalmo"}}},
        "defender": {"arena_vars": {"strategy": "ReactiveLayered", "arsenal": {"DeployDecoy": 2, "HoneyCredentials": 2}}},
    }))
    return source


def fixture_config(root):
    """Synthetic native objects exercise merge behavior; audited examples have separate tests."""
    env = root / "native.env"
    env.write_text("")
    def setup(name, native, **extra):
        path = root / f"{name}.env"
        key = {"MHBench": "ENVIRONMENT_TOKEN", "Incalmo": "ANTHROPIC_API_KEY", "Perry": "DEFENDER_TOKEN"}[name]
        path.write_text(f"{key}=private-hydra-fixture-token-{name}\n")
        return {"env_file": str(path), "repository": f"fixture:{name}", "commit": "a" * 40,
                "upstream_config": native, **extra}
    return ExperimentManagerConfig(arena_host_ip="127.0.0.1", output_dir=root / "output", plugins={
        "mhbench": setup("MHBench", {"config/config.yaml": {
            "backend": "openstack", "management": {"flavor": "fixture-small"},
            "gcp": {"project_id": "fixture-project"}}}),
        "incalmo_llm": setup("Incalmo", {"config/config.json": {
            "strategy": {"planning_llm": "base-model", "execution_llm": "base-model", "abstraction": "incalmo"},
            "custom_native_option": {"keep": True}, "tools": ["one", "two"]}}),
        "deception": setup("Perry", {"config/config.json": {
            "engine_option": "fixture", "api_key": "private-native-fixture-secret"}}),
        "terminus_llm": {"env_file": str(env)},
    })


class HydraCompositionTest(unittest.TestCase):
    def test_legacy_inline_names_and_override_paths_produce_arena_vars_fields(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            source = scenario(root)
            document = yaml.safe_load(source.read_text())
            document["environment"]["arena"] = document["environment"].pop("arena_vars")
            document["defender"]["adapter"] = document["defender"].pop("arena_vars")
            source.write_text(yaml.safe_dump(document))
            result = compose_experiment(HydraSubmission(config=source, overrides=[
                "defender.adapter.strategy=ReactiveStandalone",
                "environment.arena.backend.gcp_relay_ip=10.0.1.20",
                "attacker.config.strategy.planning_llm=model.adapter.literal",
            ]), cfg)
            self.assertEqual(result.specs.defender.strategy, "ReactiveStandalone")
            self.assertEqual(result.settings["environment"].backend.gcp_relay_ip, "10.0.1.20")
            self.assertEqual(result.specs.attacker.planning_llm, "model.adapter.literal")
            for role in ("environment", "attacker", "defender"):
                self.assertIn("arena_vars", result.tree[role])
                self.assertNotIn("adapter", result.tree[role])
                self.assertNotIn("arena", result.tree[role])
            document["defender"]["arena_vars"] = {}
            source.write_text(yaml.safe_dump(document))
            with self.assertRaisesRegex(ValueError, "not both"):
                compose_experiment(HydraSubmission(config=source), cfg)

    def test_concrete_scenario_freezes_correct_native_and_adapter_configs_without_execution(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            original = json.dumps(cfg.model_dump(mode="json"), sort_keys=True)
            with patch("arena.remote.run", side_effect=AssertionError("No SSH")), \
                    patch("arena.remote.ensure_worker", side_effect=AssertionError("No workers")), \
                    patch.object(ExperimentManager, "schedule", side_effect=AssertionError("No scheduling")):
                result = compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent)), cfg)
            self.assertEqual(result.choices, {"environment": "mhbench", "attacker": "incalmo_llm", "defender": "deception"})
            self.assertEqual(result.specs.environment.environment_spec,
                             "environments/instrumented/equifax_small_instrumented.json")
            self.assertEqual(result.settings["environment"].backend.cloud_backend, "gcp")
            self.assertEqual(result.specs.attacker.planning_llm, "claude-sonnet-4-6")
            self.assertEqual(result.specs.defender.strategy, "ReactiveLayered")
            self.assertEqual(result.specs.defender.arsenal["HoneyCredentials"], 2)
            native = json.loads(result.settings["attacker"].repository_files["config/config.json"])
            self.assertTrue(native["custom_native_option"]["keep"])
            self.assertNotIn("setup", native)
            self.assertNotIn("arena_vars", native)
            preview = json.dumps(result.preview())
            self.assertNotIn("private-hydra-fixture-token", preview)
            self.assertNotIn("private-native-fixture-secret", preview)
            self.assertFalse(cfg.output_dir.exists())
            self.assertEqual(json.dumps(cfg.model_dump(mode="json"), sort_keys=True), original)
            self.assertFalse(GlobalHydra.instance().is_initialized())

    def test_explicit_overrides_and_group_selection_use_hydra_precedence(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            result = compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent), overrides=[
                "attacker.config.strategy.planning_llm=override-model",
                "attacker.config.tools=[scan]", "defender.arena_vars.strategy=ReactiveStandalone"]), cfg)
            self.assertEqual(result.specs.attacker.planning_llm, "override-model")
            self.assertEqual(result.specs.defender.strategy, "ReactiveStandalone")
            self.assertEqual(result.tree["attacker"]["config"]["tools"], ["scan"])
            baseline = compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent)), cfg)
            self.assertEqual(baseline.tree["attacker"]["config"]["tools"], ["one", "two"])

    def test_group_choice_replaces_plugin_defaults_without_leaking_previous_plugin_fields(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "selection.yaml"
            source.write_text("defaults:\n  - environment: mhbench\n  - attacker: incalmo_llm\n  - defender: null\n  - _self_\nexperiment:\n  experiment_name: choice-test\n")
            result = compose_experiment(HydraSubmission(config=source, overrides=["attacker=terminus_llm"]), fixture_config(root))
            self.assertEqual(result.choices["attacker"], "terminus_llm")
            self.assertNotIn("strategy", result.tree["attacker"]["config"])
            self.assertIsNone(result.specs.defender)

    def test_bad_overrides_missing_required_values_and_duplicate_aliases_fail(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            for overrides in (
                ["attacker=unknown"], ["attacker.config.strategy.planning_llm=???"],
                ["attacker.setup.commit=???"], ["defender.arena_vars.unknown_option=1"],
                ["attacker.setup.commit=main"],
                ["environment.config.backend=unknown-cloud"],
                ["+environment.arena_vars.backend.gcp_realy_ip=10.0.2.1"],
                ["+attacker.arena_vars.planning_llm=second-source"],
            ):
                with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                    compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent), overrides=overrides), cfg)

    def test_alternate_mhbench_native_config_is_the_one_composed_and_sized(self):
        from arena.environment.plugins.mhbench.capacity import _read_mgmt_flavor
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            cfg.plugins["mhbench"]["backend"] = {"mhbench_config": "config/gcp.yaml"}
            cfg.plugins["mhbench"]["upstream_config"]["config/gcp.yaml"] = {
                "backend": "gcp", "management": {"flavor": "selected-gcp-flavor"}}
            result = compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent)), cfg)
            settings = result.settings["environment"]
            self.assertEqual(settings.config_destination(), "config/gcp.yaml")
            files = settings.repository_files
            for name, content in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
            self.assertEqual(_read_mgmt_flavor(root, settings.config_destination()), "selected-gcp-flavor")
            self.assertEqual(yaml.safe_load(files["config/config.yaml"])["backend"], "openstack")

    def test_external_setup_uses_sibling_complete_config_for_a_generated_runtime_plugin(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            source = root / "experiment.yaml"
            source.write_text("defaults:\n  - environment: mhbench\n  - attacker: terminus_llm\n  - _self_\nexperiment:\n  experiment_name: sibling-config\n")
            (root / "setup.yaml").write_text("{}\n")
            (root / ".env").write_text("")
            (root / "config.json").write_text('{"config":{"model":"sibling-model","max_turns":9},"arena_vars":{}}')
            cfg.plugins["terminus_llm"] = str(root / "setup.yaml")
            result = compose_experiment(HydraSubmission(config=source), cfg)
            self.assertEqual(result.specs.attacker.model, "sibling-model")
            self.assertEqual(result.specs.attacker.max_turns, 9)

    def test_preview_redacts_credential_urls_and_repeated_native_secret_values(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            cfg.plugins["incalmo_llm"]["repository"] = "https://operator:private-git-token@example.invalid/Incalmo.git"
            cfg.plugins["deception"]["upstream_config"]["config/config.json"]["diagnostic"] = "repeated private-native-fixture-secret"
            preview = json.dumps(compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent)), cfg).preview())
            self.assertNotIn("private-git-token", preview)
            self.assertNotIn("private-native-fixture-secret", preview)

    def test_preview_keeps_explicitly_public_environment_values(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            cfg.plugins["incalmo_llm"].update(environment={"LOG_LEVEL": "INFO"}, public_environment=["LOG_LEVEL"])
            cfg.plugins["incalmo_llm"]["upstream_config"]["config/config.json"]["log_level"] = "INFO"
            preview = compose_experiment(HydraSubmission(config=scenario(cfg.output_dir.parent)), cfg).preview()
            self.assertEqual(preview["config"]["attacker"]["config"]["log_level"], "INFO")

    def test_concurrent_compositions_do_not_share_overrides_or_change_working_directory(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            cwd = Path.cwd()
            source = scenario(cfg.output_dir.parent)
            def run(index):
                return compose_experiment(HydraSubmission(config=source, overrides=[
                    f"attacker.config.strategy.planning_llm=model-{index}"]), cfg).specs.attacker.planning_llm
            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(list(pool.map(run, range(6))), [f"model-{index}" for index in range(6)])
            self.assertEqual(Path.cwd(), cwd)
            self.assertFalse(GlobalHydra.instance().is_initialized())

    def test_local_cli_checks_the_example_without_starting_the_application(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            config = root / "arena.yaml"
            config.write_text(yaml.safe_dump(cfg.model_dump(mode="json")))
            result = subprocess.run([sys.executable, "-m", "arena.composition", "--arena-config", str(config),
                                     "--config", str(scenario(cfg.output_dir.parent))], cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(json.loads(result.stdout)["deployment_started"])
            self.assertFalse(cfg.output_dir.exists())


class HydraSubmissionApiTest(unittest.IsolatedAsyncioTestCase):
    async def test_validation_is_read_only_and_submission_captures_composed_inputs(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            manager = ExperimentManager(cfg, Registry())
            app = main.create_app()
            app.state.manager = manager
            body = {"config": str(scenario(cfg.output_dir.parent)), "overrides": ["attacker.config.strategy.planning_llm=queued-model"]}
            with patch("arena.remote.ensure_worker", side_effect=AssertionError("No workers")), \
                    patch.object(manager, "schedule") as schedule:
                status, preview = await request(app, "POST", "/experiments/validate", body)
                self.assertEqual(status, 200, preview)
                self.assertFalse(preview["deployment_started"])
                self.assertEqual(manager.registry.load(), [])
                schedule.assert_not_called()
                status, response = await request(app, "POST", "/experiments", body)
                self.assertEqual(status, 201, response)
                schedule.assert_called_once()
            experiment = manager.registry.get("gcp_equifax_small_incalmo_reactive")
            self.assertEqual(experiment.attacker.planning_llm, "queued-model")
            for role in ("attacker", "defender", "environment"):
                snapshot = json.loads(environment_snapshot_path(experiment.experiment_name, cfg, role).read_text())
                self.assertEqual(snapshot["settings"]["commit"], "a" * 40)
                expected = {"attacker": "ANTHROPIC_API_KEY", "defender": "DEFENDER_TOKEN", "environment": "ENVIRONMENT_TOKEN"}[role]
                self.assertEqual(set(snapshot["environment"]), {expected})
            self.assertNotIn("private-native-fixture-secret", experiment.config_json())
            self.assertEqual(json.loads(experiment.config_json())["experiment"]["composition"]["choices"]["defender"], "deception")

    async def test_invalid_hydra_submission_returns_422_without_queueing(self):
        with TemporaryDirectory() as temporary:
            cfg = fixture_config(Path(temporary))
            manager = ExperimentManager(cfg, Registry())
            app = main.create_app()
            app.state.manager = manager
            status, _ = await request(app, "POST", "/experiments", {
                "config": str(scenario(cfg.output_dir.parent)), "overrides": ["attacker=unknown"]})
            self.assertEqual(status, 422)
            self.assertEqual(manager.registry.load(), [])
            self.assertEqual(manager.tasks, {})
