"""Queue named plugin configurations together without starting remote work."""
import asyncio
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

from arena import main
from arena.composition import (
    HydraBatchSubmission, HydraSubmission, batch_preview, compose_batch, compose_experiment,
)
from arena.config import ExperimentManagerConfig
from arena.experiment import Registry
from arena.experiment import scheduling
from arena.experiment.errors import ExperimentConflict
from arena.experiment.manager import ExperimentManager
from arena.plugin_experiments import lint_directory, load_experiment_config
from arena.remote import _bundle
from arena.remote_agents import environment_snapshot_path, snapshot_environment
from test_experiment_orchestration import request


ROOT = Path(__file__).resolve().parents[2]
BATCH = ROOT / "config/experiments/example_batch.yaml"
PRESET = ROOT / "config/experiments/example_named_configs.yaml"


def fixture_config(root):
    plugins = {}
    for role, name in (("environment", "mhbench"), ("attacker", "incalmo_llm"), ("defender", "deception")):
        folder = ROOT / "arena" / role / "plugins" / name
        target = root / name
        target.mkdir()
        for path in folder.glob("example_*"):
            if path.suffix in {".json", ".yaml", ".yml"}:
                (target / path.name.removeprefix("example_")).write_text(path.read_text())
        (target / ".env").write_text(f"{role.upper()}_TOKEN=private-{role}-batch-fixture-key\n")
        plugins[name] = str(target / "setup.yaml")
    template = yaml.safe_load(PRESET.read_text())
    for role, node in template.items():
        if role in ("environment", "attacker", "defender"):
            original = Path(node["experiment_config"])
            node["experiment_config"] = str(root / original.parent.name / original.name.removeprefix("example_"))
    (root / "preset.yaml").write_text(yaml.safe_dump(template))
    batch = yaml.safe_load(BATCH.read_text())
    for item in batch["experiments"]:
        item["config"] = "preset.yaml"
        item["overrides"] = [value.replace("../../arena/attacker/plugins/incalmo_llm/example_config_haiku.json", str(root / "incalmo_llm/config_haiku.json"))
                             .replace("../../arena/defender/plugins/deception/example_config_standalone.json", str(root / "deception/config_standalone.json"))
                             for value in item["overrides"]]
    (root / "batch.yaml").write_text(yaml.safe_dump(batch))
    return ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root / "output",
                                   registry_path=root / "registry.json", plugins=plugins,
                                   max_active_experiments=1)


class NamedPluginConfigsTest(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"GOOGLE_CLOUD_PROJECT": "batch-test-project"})
        environment.start()
        self.addCleanup(environment.stop)

    def test_selected_file_is_independent_and_inline_and_cli_overrides_apply_last(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            profile = root / "Models with spaces" / "Sonnet.v2.yaml"
            profile.parent.mkdir()
            document = json.loads((root / "incalmo_llm/config_sonnet.json").read_text())
            document["config"]["strategy"].update(planning_llm="file-model", execution_llm="file-model")
            document["config"]["blacklist_ips"] = ["192.168.1.0/24"]
            profile.write_text(yaml.safe_dump(document))
            source = root / "preset.yaml"
            experiment = yaml.safe_load(source.read_text())
            experiment["attacker"]["experiment_config"] = str(profile.relative_to(root))
            experiment["attacker"]["config"] = {"strategy": {"execution_llm": "inline-model"}}
            source.write_text(yaml.safe_dump(experiment))
            # The obsolete native default is deliberately unreadable. Hundreds of unused
            # variants can be unfinished or deleted without changing the chosen config.
            (root / "incalmo_llm/repository.json").write_text("broken: [")
            (root / "incalmo_llm/config.json").write_text("broken: [")
            for index in range(150):
                (root / f"incalmo_llm/unused-{index}.yaml").write_text("broken: [")
            result = compose_experiment(HydraSubmission(config=source, overrides=[
                "attacker.config.strategy.planning_llm=last-model"]), cfg)
            self.assertEqual(result.specs.attacker.planning_llm, "last-model")
            self.assertEqual(result.specs.attacker.execution_llm, "inline-model")
            self.assertEqual(result.tree["attacker"]["config"]["blacklist_ips"], ["192.168.1.0/24"])
            self.assertEqual(result.specs._composition_source["experiment_configs"]["attacker"], str(profile.relative_to(root)))
            self.assertEqual(yaml.safe_load(profile.read_text())["config"]["strategy"]["execution_llm"], "file-model")

    def test_batch_uses_different_files_without_leaking_between_experiments(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            results = compose_batch(HydraBatchSubmission.load(root / "batch.yaml"), cfg)
            self.assertEqual([item.specs.attacker.planning_llm for item in results],
                             ["claude-sonnet-4-6", "claude-haiku-4-5", "claude-sonnet-4-6"])
            self.assertEqual([item.specs.defender.strategy for item in results],
                             ["ReactiveLayered", "ReactiveLayered", "ReactiveStandalone"])
            self.assertTrue(all(item.settings["environment"].dependency_extras() == ["gcp"] for item in results))
            self.assertNotIn("private-", json.dumps(batch_preview(results)))
            self.assertFalse(cfg.output_dir.exists())

    def test_null_selection_uses_sibling_complete_config(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            result = compose_experiment(HydraSubmission(config=root / "preset.yaml", overrides=[
                "defender.experiment_config=null"]), cfg)
            self.assertEqual(result.specs.defender.strategy, "DoNothing")
            self.assertEqual(result.specs.defender.arsenal, {})

    def test_generated_config_plugin_selects_an_absolute_path_without_default_files(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            target = root / "terminus"
            target.mkdir()
            (target / "setup.yaml").write_text("{}\n")
            (target / ".env").write_text("")
            profile = target / "short.yaml"
            profile.write_text("config: {model: custom-model, max_turns: 7}\nadapter: {}\n")
            cfg.plugins["terminus_llm"] = str(target / "setup.yaml")
            result = compose_experiment(HydraSubmission(config=root / "preset.yaml", overrides=[
                "attacker=terminus_llm", f"attacker.experiment_config={profile}"]), cfg)
            self.assertEqual(result.specs.attacker.model, "custom-model")
            self.assertEqual(result.specs.attacker.max_turns, 7)
            self.assertNotIn("strategy", result.tree["attacker"]["config"])

    def test_invalid_paths_missing_files_and_invalid_wrappers_are_rejected(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("", "config.txt", 42):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "experiment_config"):
                    load_experiment_config(root, name)
            with self.assertRaisesRegex(ValueError, "Cannot read"):
                load_experiment_config(root, "missing.json")
            target = root / "bad.json"
            for document in ({}, {"config": {}}, {"config": [], "arena_vars": {}},
                             {"config": {}, "arena_vars": {}, "setup": {"secret": "private-test-value"}}):
                target.write_text(json.dumps(document))
                with self.subTest(document=document), self.assertRaises(ValueError) as error:
                    load_experiment_config(root, target.name)
                self.assertNotIn("private-test-value", str(error.exception))

    def test_paths_can_refer_outside_plugin_directory_including_symlinks(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "plugin"
            directory.mkdir()
            outside = root / "external.json"
            outside.write_text('{"config": {"model":"test-model"}, "arena_vars": {}}')
            (directory / "link.json").symlink_to(outside)
            self.assertEqual(load_experiment_config(directory, "../external.json"),
                             load_experiment_config(directory, "link.json"))

    def test_legacy_file_keys_normalize_to_arena_vars_and_duplicate_keys_fail(self):
        from arena.experiment.models import _load_spec
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "legacy.json"
            for name in ("arena", "adapter"):
                with self.subTest(name=name):
                    document = {"config": {"model": "test-model"}, name: {}}
                    path.write_text(json.dumps(document))
                    expected = {"config": document["config"], "arena_vars": {}}
                    self.assertEqual(load_experiment_config(root, path.name), expected)
                    self.assertEqual(_load_spec(str(path)), expected)
                    self.assertEqual(_load_spec(document), expected)
                    self.assertIn(name, document, "Normalization must not change the caller's input")
                    document["arena_vars"] = {}
                    path.write_text(json.dumps(document))
                    with self.assertRaisesRegex(ValueError, "not both"):
                        load_experiment_config(root, path.name)

    def test_selected_mhbench_destination_needs_no_other_native_config(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            profile = root / "mhbench/config_gcp.json"
            document = json.loads(profile.read_text())
            document["arena_vars"]["backend"]["mhbench_config"] = "config/selected.yaml"
            profile.write_text(json.dumps(document))
            (root / "mhbench/config.json").unlink()
            result = compose_experiment(HydraSubmission(config=root / "preset.yaml"), cfg)
            self.assertEqual(set(result.settings["environment"].resolved_files()), {"config/selected.yaml"})

    def test_lint_accepts_arbitrary_names_and_checks_wrapper_shape(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in ("sonnet.v2.json", "example_config_named.json", "Mixed Case.yaml"):
                (directory / name).write_text('{"config": {"model":"test"}, "arena_vars": {}}')
            self.assertEqual(lint_directory(directory), [])
            (directory / "bad.yaml").write_text("config: []\nadapter: {}\n")
            self.assertEqual(len(lint_directory(directory)), 1)
        paths = ["arena/attacker/plugins/incalmo_llm/sonnet.json",
                 "arena/defender/plugins/deception/Reactive.yaml",
                 "arena/environment/plugins/mhbench/gcp.yml"]
        examples = ["arena/attacker/plugins/incalmo_llm/example_config.json",
                    "arena/attacker/plugins/incalmo_llm/.example.env"]
        result = subprocess.run(["git", "check-ignore", "--no-index", "--stdin"], input="\n".join(paths + examples) + "\n",
                                text=True, capture_output=True, cwd=ROOT, check=False)
        self.assertEqual(set(result.stdout.splitlines()), set(paths))

    def test_private_configs_are_excluded_from_the_shared_worker_bundle(self):
        with TemporaryDirectory(dir=ROOT / "arena") as temporary:
            folder = Path(temporary)
            for suffix in ("json", "yaml", "yml"):
                (folder / f"private-config.{suffix}").write_text("secret: private-bundle-test")
            _, data = _bundle()
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                self.assertFalse(any("private-config" in name for name in archive.getnames()))

    def test_batch_file_resolves_relative_paths_and_cli_only_validates(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cfg = fixture_config(root)
            arena_config = root / "arena.yaml"
            arena_config.write_text(yaml.safe_dump(cfg.model_dump(mode="json")))
            batch = HydraBatchSubmission.load(root / "batch.yaml")
            self.assertTrue(all(submission.config == (root / "preset.yaml").resolve() for submission in batch.experiments))
            result = subprocess.run([sys.executable, "-m", "arena.composition", "--arena-config", str(arena_config),
                                     "--batch", str(root / "batch.yaml")], cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(json.loads(result.stdout)["experiments"]), 3)
            self.assertFalse(cfg.output_dir.exists())


class BatchSubmissionApiTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        environment = patch.dict(os.environ, {"GOOGLE_CLOUD_PROJECT": "batch-api-test-project"})
        environment.start()
        self.addCleanup(environment.stop)
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.cfg = fixture_config(self.root)
        self.registry = Registry(self.cfg.registry_path)
        self.manager = ExperimentManager(self.cfg, self.registry)
        self.app = main.create_app()
        self.app.state.manager = self.manager
        self.body = HydraBatchSubmission.load(self.root / "batch.yaml").model_dump(mode="json")

    async def test_validate_then_submit_captures_every_member_before_scheduling(self):
        with patch("arena.remote.ensure_worker", side_effect=AssertionError("No SSH")), \
                patch.object(self.manager, "schedule") as schedule:
            status, preview = await request(self.app, "POST", "/experiments/batch/validate", self.body)
            self.assertEqual(status, 200, preview)
            self.assertEqual(len(preview["experiments"]), 3)
            self.assertNotIn("private-", json.dumps(preview))
            self.assertFalse(self.cfg.output_dir.exists())
            schedule.assert_not_called()
            def scheduled(experiment):
                self.assertEqual(len(self.registry.load()), 3)
                self.assertEqual(len(Registry(self.cfg.registry_path).load()), 3)
                for member in self.registry.load():
                    for role in ("attacker", "defender", "environment"):
                        self.assertTrue(environment_snapshot_path(member.experiment_name, self.cfg, role).exists())
            schedule.side_effect = scheduled
            status, response = await request(self.app, "POST", "/experiments/batch", self.body)
            self.assertEqual(status, 201, response)
            self.assertEqual([item["experiment_name"] for item in response["experiments"]],
                             ["sonnet_reactive", "haiku_reactive", "sonnet_standalone"])
            self.assertEqual(schedule.call_count, 3)
        first = json.loads(environment_snapshot_path("sonnet_reactive", self.cfg, "attacker").read_text())
        second = json.loads(environment_snapshot_path("haiku_reactive", self.cfg, "attacker").read_text())
        self.assertNotEqual(first["repository_files"], second["repository_files"])
        (self.root / "incalmo_llm/config_haiku.json").unlink()
        (self.root / "incalmo_llm/.env").write_text("ATTACKER_TOKEN=changed-after-submission\n")
        frozen = json.loads(environment_snapshot_path("haiku_reactive", self.cfg, "attacker").read_text())
        self.assertEqual(json.loads(frozen["repository_files"]["config/config.json"])["strategy"]["planning_llm"],
                         "claude-haiku-4-5")
        self.assertEqual(frozen["environment"]["ATTACKER_TOKEN"], "private-attacker-batch-fixture-key")

    async def test_batch_file_envelope_and_empty_or_invalid_files(self):
        status, result = await request(self.app, "POST", "/experiments/batch/validate", {"batch": str(self.root / "batch.yaml")})
        self.assertEqual(status, 200, result)
        for body in ({"experiments": []}, {"batch": str(self.root / "missing.yaml")}):
            with self.subTest(body=body):
                status, _ = await request(self.app, "POST", "/experiments/batch", body)
                self.assertEqual(status, 422)
                self.assertEqual(self.registry.load(), [])

    async def test_invalid_second_member_duplicate_names_or_overwrite_queue_nothing(self):
        for overrides in (["attacker.experiment_config=experiment_missing.json"],
                          ["experiment.experiment_name=sonnet_reactive"], ["experiment.overwrite=true"]):
            body = deepcopy(self.body)
            body["experiments"][1]["overrides"] += overrides
            with self.subTest(overrides=overrides), patch.object(self.manager, "schedule") as schedule:
                status, response = await request(self.app, "POST", "/experiments/batch", body)
                self.assertEqual(status, 422, response)
                self.assertIn("Batch experiment 2", response["detail"])
                self.assertEqual(self.registry.load(), [])
                schedule.assert_not_called()
                self.assertFalse(self.cfg.output_dir.exists())

    async def test_existing_output_or_registered_name_rejects_the_whole_batch(self):
        for existing_kind in ("output", "registry"):
            with self.subTest(existing_kind=existing_kind), patch.object(self.manager, "schedule") as schedule:
                if existing_kind == "output":
                    path = self.cfg.output_dir / "haiku_reactive"
                    path.mkdir(parents=True)
                else:
                    specs = compose_batch(HydraBatchSubmission.model_validate(self.body), self.cfg)[1].specs
                    await self.registry.add(self.manager._queued_experiment(specs))
                status, response = await request(self.app, "POST", "/experiments/batch", self.body)
                self.assertEqual(status, 409, response)
                self.assertEqual(len(self.registry.load()), int(existing_kind == "registry"))
                self.assertFalse(environment_snapshot_path("sonnet_reactive", self.cfg, "attacker").exists())
                schedule.assert_not_called()
                if existing_kind == "output":
                    path.rmdir()

    async def test_snapshot_failure_rolls_back_every_member_and_schedules_nothing(self):
        def snapshot(name, *args, **kwargs):
            if name == "haiku_reactive":
                raise OSError("fixture disk write failure")
            return snapshot_environment(name, *args, **kwargs)
        with patch("arena.remote_agents.snapshot_environment", side_effect=snapshot), \
                patch.object(self.manager, "schedule") as schedule:
            with self.assertRaises(OSError):
                await self.manager.submit_batch(HydraBatchSubmission.model_validate(self.body))
            self.assertEqual(self.registry.load(), [])
            self.assertFalse(list(self.cfg.output_dir.rglob("*.json")))
            schedule.assert_not_called()

    async def test_registry_persistence_failure_rolls_back_memory_and_snapshots(self):
        with patch.object(self.registry, "_persist", side_effect=OSError("fixture disk failure")), \
                patch.object(self.manager, "schedule") as schedule:
            with self.assertRaises(OSError):
                await self.manager.submit_batch(HydraBatchSubmission.model_validate(self.body))
            self.assertEqual(self.registry.load(), [])
            self.assertFalse(list(self.cfg.output_dir.rglob("*.json")))
            schedule.assert_not_called()

    async def test_concurrent_duplicate_batches_only_accept_one_complete_batch(self):
        submission = HydraBatchSubmission.model_validate(self.body)
        with patch.object(self.manager, "schedule") as schedule:
            results = await asyncio.gather(self.manager.submit_batch(submission), self.manager.submit_batch(submission),
                                           return_exceptions=True)
        self.assertEqual(sum(isinstance(result, ExperimentConflict) for result in results), 1)
        self.assertEqual(len(self.registry.load()), 3)
        self.assertEqual(schedule.call_count, 3)

    async def test_normal_scheduler_runs_the_batch_in_order_when_active_limit_is_one(self):
        starts, finishes = [], []
        active = 0
        async def run(manager, experiment, on_deploy=None):
            nonlocal active
            active += 1
            self.assertEqual(active, 1)
            starts.append(experiment.experiment_name)
            await asyncio.sleep(0.01)
            finishes.append(experiment.experiment_name)
            active -= 1
        with patch.object(scheduling, "run_experiment", side_effect=run):
            status, response = await request(self.app, "POST", "/experiments/batch", self.body)
            self.assertEqual(status, 201, response)
            await asyncio.wait_for(asyncio.gather(*self.manager.tasks.values()), timeout=2)
        self.assertEqual(starts, ["sonnet_reactive", "haiku_reactive", "sonnet_standalone"])
        self.assertEqual(finishes, starts)


if __name__ == "__main__":
    unittest.main()
