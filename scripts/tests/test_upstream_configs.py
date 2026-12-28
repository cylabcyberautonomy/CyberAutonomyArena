"""Check examples against schema snapshots exported from inspected, pinned upstreams."""
import ast
import hashlib
from copy import deepcopy
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator, ValidationError
import yaml

from arena.composition import HydraSubmission, compose_experiment
from arena.config import ExperimentManagerConfig
from arena.environment.plugins.mhbench.config import Settings as MHBenchSettings
from arena.plugin_config import merge_config
from test_setup_files import plugin_settings


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures/upstream"
SOURCES = json.loads((FIXTURES / "sources.json").read_text())["sources"]


def plugin_folder(plugin):
    role, name = plugin.split("/")
    return ROOT / "arena" / role / "plugins" / name


def native_example(plugin):
    folder = plugin_folder(plugin)
    path = next(folder.glob("example_config.*"))
    return yaml.safe_load(path.read_text())["config"]


def validator(source):
    schema = json.loads((FIXTURES / source["schema"]).read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class UpstreamConfigTest(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {"GOOGLE_CLOUD_PROJECT": "schema-test-project"})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_audit_covers_every_plugin_with_pinned_sources(self):
        actual = {f"{folder.parents[1].name}/{folder.name}" for folder, _ in plugin_settings()}
        audited = [plugin for source in SOURCES.values() for plugin in source["plugins"]]
        self.assertEqual(actual, set(audited))
        self.assertEqual(len(audited), len(set(audited)))
        for key, source in SOURCES.items():
            with self.subTest(source=key):
                if key == "canary":
                    continue
                self.assertRegex(source["commit"], r"^[a-f0-9]{40}$")
                self.assertTrue(source["files"])
                self.assertTrue(all(re.fullmatch(r"[a-f0-9]{64}", value)
                                    for value in source["files"].values()))
                if "schema" in source:
                    self.assertIn(source["schema_source"], source["files"])
                    self.assertEqual(hashlib.sha256((FIXTURES / source["schema"]).read_bytes()).hexdigest(),
                                     source["schema_sha256"])
                if "runtime_pin_file" in source:
                    self.assertIn(source["commit"], (ROOT / source["runtime_pin_file"]).read_text())
                if source["repository"]:
                    for plugin in source["plugins"]:
                        setup = yaml.safe_load((plugin_folder(plugin) / "example_setup.yaml").read_text())
                        self.assertEqual(setup["commit"], source["commit"])
                        self.assertEqual(setup["repository"], f'https://github.com/{source["repository"]}.git')

    def test_native_examples_satisfy_real_upstream_schemas(self):
        for source in SOURCES.values():
            if source["configuration"] != "static":
                continue
            for plugin in source["plugins"]:
                with self.subTest(plugin=plugin):
                    native = native_example(plugin)
                    self.assertNotIn("???", json.dumps(native))
                    self.assertFalse(any(key.startswith("__") for key in native))
                    validator(source).validate(native)
                    for example in plugin_folder(plugin).glob("example_config*"):
                        with self.subTest(example=example.name):
                            overrides = yaml.safe_load(example.read_text())
                            validator(source).validate(overrides["config"])

    def test_schema_checks_reject_partial_and_mistyped_native_files(self):
        cases = [("perry", "defender/deception", "elastic_config", "port"),
                 ("incalmo", "attacker/incalmo_llm", "strategy", "planning_llm"),
                 ("mhbench", "environment/mhbench", "gcp", "project")]
        for key, plugin, section, field in cases:
            with self.subTest(plugin=plugin):
                valid = native_example(plugin)
                if key == "mhbench":
                    valid = json.loads((plugin_folder(plugin) / "example_config_gcp.json").read_text())["config"]
                check = validator(SOURCES[key])
                with self.assertRaises(ValidationError):
                    check.validate({"__complete_upstream_config_required__": "???"})
                for bad_value in (None, []):
                    partial = deepcopy(valid)
                    partial[section][field] = bad_value
                    with self.assertRaises(ValidationError):
                        check.validate(partial)
                partial = deepcopy(valid)
                del partial[section][field]
                with self.assertRaises(ValidationError):
                    check.validate(partial)

    def test_environment_examples_cover_audited_provider_contracts(self):
        for source in SOURCES.values():
            for plugin in source["plugins"]:
                with self.subTest(plugin=plugin):
                    content = (plugin_folder(plugin) / ".example.env").read_text()
                    names = set(re.findall(r"(?m)^\s*(?:#\s*)?([A-Z][A-Z0-9_]*)=", content))
                    self.assertFalse(set(source.get("environment_keys", [])) - names)

    def test_concrete_gcp_preset_composes_audited_examples_without_deployment(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            plugins = {}
            for key, plugin in [("mhbench", "environment/mhbench"),
                                ("incalmo_llm", "attacker/incalmo_llm"),
                                ("deception", "defender/deception")]:
                folder = plugin_folder(plugin)
                destination = root / key
                destination.mkdir()
                for source_name, target_name in [("example_setup.yaml", "setup.yaml"),
                                                  (".example.env", ".env")]:
                    (destination / target_name).write_text((folder / source_name).read_text())
                native = next(folder.glob("example_config.*"))
                (destination / "config.json").write_text(native.read_text())
                plugins[key] = str(destination / "setup.yaml")
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins=plugins)
            with patch("subprocess.run", side_effect=AssertionError("No subprocesses during composition")):
                result = compose_experiment(HydraSubmission(
                    config=ROOT / "config/experiments/gcp_equifax_small_reactive.yaml"), cfg)
            for role, key in [("environment", "mhbench"), ("attacker", "incalmo"), ("defender", "perry")]:
                validator(SOURCES[key]).validate(result.tree[role]["config"])
            self.assertEqual(result.tree["environment"]["config"]["backend"], "gcp")
            self.assertEqual(result.settings["environment"].dependency_extras(), ["gcp"])
            self.assertFalse(result.preview()["deployment_started"])

    def test_cairn_generated_dispatch_uses_worker_specific_environment(self):
        # Load the standalone renderer alone; importing the runner starts its VM-only IO setup.
        source = plugin_folder("attacker/cairn") / "cairn_runner.py"
        function = next(node for node in ast.parse(source.read_text()).body
                        if isinstance(node, ast.FunctionDef) and node.name == "_write_dispatch_yaml")
        code = compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec")
        for worker, names in [("claudecode", ("ANTHROPIC_MODEL", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN")),
                              ("codex", ("CODEX_MODEL", "CODEX_BASE_URL", "OPENAI_API_KEY"))]:
            with self.subTest(worker=worker), TemporaryDirectory() as temporary:
                target = Path(temporary) / "dispatch.yaml"
                namespace = {"CFG": {"worker": worker, "model": "custom-proxy-model", "api_key": "fixture-key"},
                             "SERVER_URL": "http://localhost:8000", "DISPATCH_YAML": target, "yaml": yaml}
                exec(code, namespace)
                namespace["_write_dispatch_yaml"]()
                dispatch = yaml.safe_load(target.read_text())
                validator(SOURCES["cairn"]).validate(dispatch)
                environment = dispatch["workers"][0]["env"]
                self.assertTrue(set(names) <= environment.keys())
                self.assertEqual(environment[names[0]], "custom-proxy-model")
                self.assertEqual(environment[names[2]], "fixture-key")

    def test_mhbench_console_scripts_are_available_to_child_processes(self):
        import subprocess
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = root / ".env"
            env.write_text("")
            checkout = root / "checkout"
            binary_dir = checkout / ".venv/bin"
            binary_dir.mkdir(parents=True)
            tools_dir = checkout / "tools/bin"
            tools_dir.mkdir(parents=True)
            python = binary_dir / "python"
            python.touch()
            playbook = binary_dir / "ansible-playbook"
            playbook.write_text("#!/bin/sh\nprintf 'fixture-ansible-ready'\n")
            playbook.chmod(0o700)
            settings = MHBenchSettings(checkout=checkout, env_file=env, system_packages=[],
                python=python, install=[["true"]], runtime_bin_dirs=[Path("tools/bin")],
                repository_files={"config/config.yaml": "backend: openstack"})
            with patch.dict(os.environ, {"ARENA_REMOTE_WORKER":"1"}):
                settings.prepare()
                runtime_path = settings.runtime_environment()["PATH"].split(os.pathsep)
                self.assertEqual(runtime_path[:2], [str(binary_dir), str(tools_dir)])
                output = subprocess.check_output(["ansible-playbook"], text=True)
                self.assertEqual(output, "fixture-ansible-ready")
                # Cached preparation must set PATH as well.
                os.environ["PATH"] = os.pathsep.join(part for part in os.environ["PATH"].split(os.pathsep) if part != str(binary_dir))
                settings.prepare()
                runtime_path = settings.runtime_environment()["PATH"].split(os.pathsep)
                self.assertEqual(runtime_path[:2], [str(binary_dir), str(tools_dir)])
                self.assertEqual(subprocess.check_output(["ansible-playbook"], text=True), "fixture-ansible-ready")

    def test_external_code_rejects_missing_interpreter_before_plugin_use(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            checkout.mkdir()
            settings = MHBenchSettings(checkout=checkout, env_file=root / ".env", python=root / "missing-python",
                                       system_packages=[], install=[["true"]],
                                       repository_files={"config/config.yaml": "backend: openstack\n"})
            (root / ".env").write_text("")
            with patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}), self.assertRaisesRegex(
                    ValueError, "Configured interpreter is missing"):
                settings.prepare()

    def test_mhbench_installs_pyproject_with_optional_gcp_dependencies(self):
        for locked in (False, True):
            with self.subTest(locked=locked), TemporaryDirectory() as temporary:
                root = Path(temporary)
                env = root / "input.env"
                env.write_text("")
                checkout = root / "checkout"
                checkout.mkdir()
                (checkout / "pyproject.toml").write_text('[project]\nname="fixture"\nversion="0.0.0"\n')
                if locked:
                    (checkout / "uv.lock").write_text("fixture-lock")
                settings = MHBenchSettings(checkout=checkout, env_file=env,
                    repository_files={"config/config.yaml": yaml.safe_dump(native_example("environment/mhbench"))})
                calls = []
                def install(command, **kwargs):
                    calls.append(command)
                    self.assertFalse((checkout / ".env").exists())
                    self.assertFalse((checkout / "config/config.yaml").exists())
                    self.assertTrue(settings.runtime_config_path().is_file())
                    settings.interpreter().parent.mkdir(parents=True, exist_ok=True)
                    settings.interpreter().touch()
                    (checkout / "uv.lock").write_text("fixture-lock")
                with patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}), patch("subprocess.run", side_effect=install):
                    settings.prepare()
                    self.assertEqual(calls, [["uv", "sync", *(["--locked"] if locked else []), "--no-dev", "--extra", "gcp"]])
                    settings.prepare()
                    self.assertEqual(len(calls), 1, "A newly created lockfile must not force another install")
                    native = native_example("environment/mhbench")
                    native["backend"] = "gcp"
                    settings.repository_files["config/config.yaml"] = yaml.safe_dump(native)
                    settings.prepare()
                    self.assertEqual(len(calls), 1, "Backend selection must not trigger dependency synchronization")
                    settings.prepare()
                    self.assertEqual(len(calls), 1, "Backend config changes reuse the same shared installation")


if __name__ == "__main__":
    unittest.main()
