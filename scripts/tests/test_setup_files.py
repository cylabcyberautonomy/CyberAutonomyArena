"""Exercise every plugin's setup inputs without upstream services or credentials."""
import asyncio
import importlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import yaml

from arena.config import ExperimentManagerConfig
from arena.plugin_config import ExternalCodeSettings, ExperimentConfig
from arena.plugin_experiments import lint_directory, lint_setup
from arena.remote import _bundle
from arena.remote_agents import snapshot_environment, environment_snapshot_path, validate_installation
from arena.secret_environment import environment_files, read_env


ROOT = Path(__file__).resolve().parents[2]


def plugin_settings():
    for path in sorted((ROOT / "arena").glob("*/plugins/*/config.py")):
        module = importlib.import_module(".".join(path.relative_to(ROOT).with_suffix("").parts))
        yield path.parent, module.Settings


def example_defaults(folder, cls):
    runtime = importlib.import_module(cls.__module__).RunConfig
    values = {name: field.get_default(call_default_factory=True) for name, field in runtime.model_fields.items()
              if not field.is_required()}
    values.update(cls.adapter_defaults)
    source = folder / "example_config.json"
    document = yaml.safe_load(source.read_text())
    native = document["config"]
    options = document["arena_vars"] if cls.required_config_files else native
    values.update({key: value for key, value in options.items() if key in runtime.model_fields})
    for field, (name, *path) in cls.runtime_config_paths.items():
        value = native
        for key in path:
            if not isinstance(value, dict) or key not in value:
                break
            value = value[key]
        else:
            values[field] = value
    return values


class PluginSetupTest(unittest.TestCase):
    def test_complete_examples_resolve_every_registered_plugin_without_other_configs(self):
        from arena.composition import registries
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for registry in registries().values():
                for name, plugin_type in registry.registered_plugins().items():
                    with self.subTest(plugin=name):
                        cls = plugin_type.settings_type
                        folder = cls.package_directory()
                        target = root / name
                        target.mkdir()
                        (target / "setup.yaml").write_text((folder / "example_setup.yaml").read_text())
                        (target / ".env").write_text("")
                        cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins={cls.plugin_key: str(target / "setup.yaml")})
                        settings = cls.load(cfg, standalone_config=True)
                        document = json.loads((folder / "example_config.json").read_text())
                        plugin, selected = settings.for_experiment(plugin_type, document, name)
                        selected.validate_setup()
                        self.assertEqual(plugin.type, name)
                        self.assertEqual(set(selected.resolved_files()), selected.required_destinations())

    def test_commit_is_public_and_legacy_revision_remains_readable(self):
        from arena.attacker.plugins.cai.config import Settings
        for key in ("commit", "revision"):
            with self.subTest(key=key):
                settings = Settings.model_validate({key: "a" * 40})
                self.assertEqual(settings.commit, "a" * 40)
                self.assertEqual(settings.model_dump()["commit"], "a" * 40)
                self.assertNotIn("revision", settings.model_dump())

    def test_every_plugin_declares_complete_setup_inputs(self):
        for folder, settings_type in plugin_settings():
            with self.subTest(plugin=folder.name):
                self.assertIn("required_config_files", settings_type.__dict__,
                              "Declare required upstream files explicitly, including an empty set")
                example = yaml.safe_load((folder / "example_setup.yaml").read_text())
                self.assertEqual(lint_setup(folder / "example_setup.yaml"), [])
                self.assertEqual(lint_directory(folder), [])
                self.assertTrue((folder / ".example.env").is_file())
                self.assertFalse({"upstream_config", "experiment_defaults", "repository_files"} & example.keys())
                if issubclass(settings_type, ExternalCodeSettings):
                    self.assertTrue({"repository", "commit"} <= example.keys())
                runtime = importlib.import_module(settings_type.__module__).RunConfig
                values = json.loads((folder / "example_config.json").read_text())
                defaults = example_defaults(folder, settings_type)
                self.assertFalse(set(runtime.model_fields) - defaults.keys())
                runtime.model_validate(defaults)
                self.assertEqual(set(values), {"config", "arena_vars"})
                for field, path in settings_type.runtime_config_paths.items():
                    self.assertIn(field, runtime.model_fields)
                    self.assertGreaterEqual(len(path), 2)
                    self.assertIn(path[0], settings_type.required_config_files)
                settings_type.model_validate(example)

    def test_setup_lint_requires_repository_link_for_real_and_example_files(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for filename in ("setup.yaml", "example_setup.yaml"):
                path = directory / filename
                for document in ({}, {"checkout": "/existing/checkout"}, {"repository": None},
                                 {"repository": ""}, {"repository": "???"}, {"repository": "/local/repo"},
                                 {"repository": "https://github.com"}, {"repository": "not a link"},
                                 {"repository": "https://user:private-lint-value@/"}, {"repository": []}):
                    with self.subTest(filename=filename, document=document):
                        path.write_text(yaml.safe_dump(document))
                        errors = lint_directory(directory)
                        self.assertTrue(errors)
                        self.assertTrue(any(filename in error for error in errors))
                        self.assertNotIn("private-lint-value", str(errors))
                for repository in ("https://github.com/owner/repo.git", "ssh://git@github.com/owner/repo.git",
                                   "git@github.com:owner/repo.git", "http://git.internal/owner/repo"):
                    with self.subTest(filename=filename, repository=repository):
                        path.write_text(yaml.safe_dump({"repository": repository}))
                        self.assertEqual(lint_directory(directory), [])
                path.unlink()

    def test_sliver_repository_metadata_does_not_clone_a_server_into_the_client_venv(self):
        from arena.attacker.plugins.sliver.config import Settings
        with TemporaryDirectory() as temporary:
            env = Path(temporary) / ".env"
            env.write_text("")
            settings = Settings(repository="https://github.com/BishopFox/sliver.git", commit="a" * 40, env_file=env)
            with patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}), \
                    patch.object(ExternalCodeSettings, "prepare", side_effect=AssertionError("Server source is installed separately")):
                settings.prepare()

    def test_source_reference_accepts_ssh_links_and_rejects_unpinned_revisions(self):
        from arena.attacker.plugins.cai.config import Settings
        settings = Settings(repository="git@github.com:owner/repo.git", commit="a" * 40)
        self.assertEqual(settings.source_reference("unused", "b" * 40),
                         ("ssh://git@github.com/owner/repo.git", "a" * 40))
        with self.assertRaisesRegex(ValueError, "pinned Git commit"):
            Settings(commit="main").source_reference("https://github.com/owner/repo.git", "b" * 40)

    def test_generated_config_installers_use_repository_and_revision_from_setup(self):
        from arena.attacker import AttackerPlugin
        from arena.attacker.env_spec import AttackerSetupAccess
        from arena.attacker.plugins.sliver import sliver_c2
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = root / ".env"
            env.write_text("")
            repository = "https://github.com/example/fork.git"
            commit = "a" * 40
            values = {"repository": repository, "commit": commit, "env_file": str(env)}
            access = [AttackerSetupAccess(host="fixture", user="root")]
            for name in ("cai_llm", "terminus_llm", "cairn", "openshell"):
                with self.subTest(plugin=name):
                    cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins={name: values})
                    cls = AttackerPlugin.get_plugin(name)
                    plugin = cls.model_validate({"type": name, **cls.settings_type.adapter_defaults})
                    process = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(b"", b"")))
                    with patch("asyncio.create_subprocess_exec", new=AsyncMock(return_value=process)) as execute:
                        asyncio.run(plugin.setup(SimpleNamespace(experiment_name="fixture"), cfg, None, access=access))
                    command = execute.call_args.args[-1]
                    self.assertIn(repository, command)
                    self.assertIn(commit, command)
                    subprocess.run(["sh", "-n", "-c", command], check=True, capture_output=True)
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins={"sliver_llm": values})
            with patch.object(sliver_c2, "_STATE_DIR", root / "sliver"), \
                    patch.object(sliver_c2, "_ssh_run", new=AsyncMock(return_value=(1, "fixture failure"))) as execute:
                with self.assertRaisesRegex(RuntimeError, "install on foothold failed"):
                    asyncio.run(sliver_c2.setup_c2("fixture", cfg, access[0]))
                command = execute.call_args.args[1]
                self.assertIn(repository, command)
                self.assertIn(commit, command)
                subprocess.run(["sh", "-n", "-c", command], check=True, capture_output=True)

    def test_existing_upstream_readers_have_required_file_contracts(self):
        expected = {"incalmo_llm", "incalmo_strategy", "llm_soc", "deception", "prompt_injection"}
        for folder, settings_type in plugin_settings():
            if folder.name in expected:
                self.assertIn("config/config.json", settings_type.required_config_files)
            if folder.name == "mhbench":
                self.assertIn("config/config.yaml", settings_type.required_config_files)

    def test_missing_env_or_config_fails_for_every_plugin(self):
        with TemporaryDirectory() as temporary:
            env = Path(temporary) / ".env"
            env.write_text("")
            for folder, cls in plugin_settings():
                with self.subTest(plugin=folder.name):
                    with self.assertRaisesRegex(ValueError, "must supply env_file"):
                        cls().validate_setup()
                    with self.assertRaisesRegex(ValueError, "Environment file does not exist"):
                        cls(env_file=env.with_name("missing.env")).validate_setup()
                    if cls.required_config_files:
                        with self.assertRaisesRegex(ValueError, "must supply config_files"):
                            cls(env_file=env).validate_setup()
                        for name in cls.required_config_files:
                            with self.assertRaisesRegex(ValueError, "config file does not exist"):
                                cls(env_file=env, config_files={name: env.with_name("missing")}).validate_setup()
                            for content in ("{}", "null", "broken: [", "[]"):
                                with self.subTest(content=content), self.assertRaises(ValueError):
                                    cls(env_file=env, repository_files={name: content}).validate_setup()

    def test_default_setup_discovery_for_every_plugin(self):
        for folder, cls in plugin_settings():
            with self.subTest(plugin=folder.name), TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / ".env").write_text("")
                config_files = {}
                for index, name in enumerate(cls.required_config_files):
                    source = root / f"source-{index}.json"
                    source.write_text('{"complete": true}')
                    config_files[name] = source.name
                values = {"env_file": ".env", "config_files": config_files}
                if issubclass(cls, ExternalCodeSettings):
                    values["checkout"] = str(root / "vm-checkout")
                (root / "repository.yaml").write_text(yaml.safe_dump(values))
                with patch("arena.plugin_config.inspect.getfile", return_value=str(root / "config.py")):
                    settings = cls.load(ExperimentManagerConfig(arena_host_ip="localhost"))
                settings.validate_setup()
                self.assertEqual(settings.env_file, root / ".env")
                self.assertEqual(set(settings.resolved_files()), cls.required_config_files)

    def test_mhbench_requires_the_selected_backend_config(self):
        _, cls = next((folder, cls) for folder, cls in plugin_settings() if folder.name == "mhbench")
        settings = cls(backend={"mhbench_config": "config/gcp.yaml"},
                       repository_files={"config/config.yaml": "management: {flavor: test}"})
        with self.assertRaisesRegex(ValueError, "config/gcp.yaml"):
            settings.resolved_files()

    def test_setup_rejects_invalid_paths_without_exposing_contents(self):
        _, cls = next((folder, cls) for folder, cls in plugin_settings() if folder.name == "incalmo_llm")
        with TemporaryDirectory() as temporary:
            source = Path(temporary) / "repository.yaml"
            for values in ({"env_file": ["private-value"]}, {"config_files": {"config/config.json": {"secret": "private-value"}}}):
                source.write_text(yaml.safe_dump(values))
                with self.assertRaises(ValueError) as error:
                    cls.load(ExperimentManagerConfig(arena_host_ip="localhost", plugins={cls.plugin_key: str(source)}))
                self.assertNotIn("private-value", str(error.exception))

    def test_fresh_clones_receive_all_files_before_install_for_every_external_plugin(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            upstream = root / "upstream"
            upstream.mkdir()
            (upstream / ".gitignore").write_text(".env\nconfig/\n")
            (upstream / "bin").mkdir()
            (upstream / "bin" / "velociraptor").write_text("test fixture")
            def git(*args):
                return subprocess.check_output(["git", "-C", str(upstream), *args], stderr=subprocess.PIPE).decode().strip()
            git("init")
            git("add", ".")
            git("-c", "user.name=Arena Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
            commit = git("rev-parse", "HEAD")
            env = root / "input.env"
            env.write_text('SETUP_TOKEN="fresh-clone-test-token"\n')
            for folder, cls in plugin_settings():
                if not issubclass(cls, ExternalCodeSettings):
                    continue
                if not cls.requires_repository_lease:
                    # Explicit config-path integrations have their own concurrent
                    # process tests; their checkout must not receive runtime inputs.
                    continue
                with self.subTest(plugin=folder.name), patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}):
                    checkout = root / cls.plugin_key
                    contents = {name: json.dumps({"nested": {"value": folder.name}})
                                for name in cls.required_config_files}
                    # The installer itself must see the files, rather than receiving them afterward.
                    script = ("from pathlib import Path; from dotenv import dotenv_values; "
                              "assert dotenv_values('.env')['SETUP_TOKEN']=='fresh-clone-test-token'; "
                              f"expected={contents!r}; "
                              "assert all(Path(k).read_text()==v for k,v in expected.items()); "
                              "Path('.venv/bin').mkdir(parents=True, exist_ok=True); "
                              "Path('.venv/bin/python').write_text('fixture interpreter'); "
                              "Path('.install-ran').write_text('ok')")
                    settings = cls(repository=str(upstream), commit=commit, checkout=checkout,
                                   env_file=env, repository_files=contents, system_packages=[],
                                   install=[[sys.executable, "-c", script]])
                    settings.prepare()
                    self.assertEqual((checkout / ".install-ran").read_text(), "ok")
                    self.assertEqual(read_env(checkout / ".env")["SETUP_TOKEN"], "fresh-clone-test-token")
                    self.assertEqual((checkout / ".env").stat().st_mode & 0o777, 0o600)
                    for name, content in contents.items():
                        self.assertEqual((checkout / name).read_text(), content)
                        self.assertEqual((checkout / name).stat().st_mode & 0o777, 0o600)
                    # The install cache must not skip recreating missing gitignored files.
                    (checkout / ".env").unlink()
                    for name in contents:
                        (checkout / name).unlink()
                    settings.prepare()
                    self.assertTrue((checkout / ".env").is_file())
                    self.assertTrue(all((checkout / name).is_file() for name in contents))

    def test_setup_file_paths_and_actor_snapshots(self):
        _, cls = next((folder, cls) for folder, cls in plugin_settings() if folder.name == "incalmo_llm")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            plugin = root / "plugin"
            plugin.mkdir()
            (plugin / ".env").write_text("KEY=original\n")
            (plugin / "full.json").write_text('{"complete": true}')
            (plugin / "repository.yaml").write_text(yaml.safe_dump({
                "env_file": ".env", "repository": "local-fixture", "commit": "sha",
                "config_files": {"config/config.json": "full.json"}}))
            config = root / "config.yaml"
            config.write_text(yaml.safe_dump({"arena_host_ip": "127.0.0.1", "output_dir": str(root),
                                               "plugins": {cls.plugin_key: "plugin/repository.yaml"}}))
            cfg = ExperimentManagerConfig.load(config)
            settings = validate_installation(SimpleNamespace(settings_type=cls), cfg)
            snapshot_environment("queued", cfg, "attacker", settings)
            (plugin / ".env").write_text("KEY=changed\n")
            (plugin / "full.json").write_text('{"changed": true}')
            snapshot = json.loads(environment_snapshot_path("queued", cfg, "attacker").read_text())
            self.assertEqual(snapshot["environment"]["KEY"], "original")
            self.assertEqual(snapshot["repository_files"]["config/config.json"], '{"complete": true}')
            excluded = environment_files(cfg)
            self.assertIn((plugin / "full.json").resolve(), excluded)
            self.assertIn((plugin / ".env").resolve(), excluded)

    def test_config_destinations_cannot_escape_checkout(self):
        for _, cls in plugin_settings():
            for name in ("../outside", "/tmp/outside", ".git/config", ".env", ".", "config/../file"):
                with self.subTest(plugin=cls.plugin_key, name=name), self.assertRaises(ValueError):
                    cls(repository_files={name: "data"})

    def test_arena_example_contains_no_plugin_settings(self):
        example = yaml.safe_load((ROOT / "config/example_config.yaml").read_text())
        self.assertFalse({"plugins", "env_backend", "mhbench_dir", "os_cloud"} & example.keys())

    def test_removed_flat_plugin_paths_are_rejected(self):
        with self.assertRaises(ValueError):
            ExperimentManagerConfig.model_validate({
                "arena_host_ip": "localhost",
                "mhbench_dir": "/old/mhbench",
                "mhbench_python": "/old/mhbench/.venv/bin/python",
            })

    def test_bundle_excludes_local_plugin_setup_sources(self):
        # Temporary files inside arena prove the bundle filter, including a custom YAML source.
        with TemporaryDirectory(dir=ROOT / "arena") as temporary:
            root = Path(temporary)
            env = root / "private.env"
            config = root / "private.yaml"
            setup = root / "repository.yaml"
            env.write_text("KEY=private\n")
            config.write_text("password: private\n")
            setup.write_text(yaml.safe_dump({"env_file": "private.env", "config_files": {"config/config.yaml": "private.yaml"}}))
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", plugins={"fixture": str(setup)})
            _, data = _bundle(environment_files(cfg))
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                names = archive.getnames()
            self.assertFalse(any(str(root.relative_to(ROOT)) in name for name in names))

    def test_actor_transport_uses_snapshot_after_sources_are_removed(self):
        from arena.remote_agents import prepare
        from arena.attacker.env_spec import AttackerEnvSpec, AttackerBox, AttackerSetupAccess
        _, cls = next((folder, cls) for folder, cls in plugin_settings() if folder.name == "incalmo_llm")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = root / ".env"
            env.write_text("KEY=original\n")
            source = root / "config.json"
            source.write_text('{"required": "original"}')
            settings = cls(repository="original-repo", commit="original-sha", env_file=env,
                           config_files={"config/config.json": source})
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root)
            snapshot_environment("queued", cfg, "attacker", settings)
            env.unlink()
            source.unlink()
            cfg.plugins[cls.plugin_key] = "/missing/changed-repository.yaml"
            experiment = SimpleNamespace(experiment_name="queued", metadata={
                "attacker": {"config": {}}, "defender": {"config": {"private": "other-role"}},
                "environment": {"deployed": None}})
            spec = AttackerEnvSpec(box=AttackerBox(name="attacker", ip="10.0.0.2"))
            access = AttackerSetupAccess(host="10.0.0.2", user="root")
            with patch("arena.remote_agents.ensure_worker", return_value="/worker"), \
                    patch("arena.remote_agents.write") as write, \
                    patch("arena.remote_agents.arun", new_callable=AsyncMock), \
                    patch("arena.remote_agents.wait_state", new_callable=AsyncMock):
                asyncio.run(prepare(SimpleNamespace(settings_type=cls), experiment, cfg, "attacker", spec, [access]))
            jobs = [json.loads(call.args[2]) for call in write.call_args_list if call.args[1].endswith("job.json")]
            transmitted = jobs[0]["config"]["plugins"][cls.plugin_key]
            self.assertEqual(transmitted["repository"], "original-repo")
            self.assertEqual(transmitted["config_files"], {})
            self.assertNotIn("repository_files", transmitted)
            self.assertEqual(set(transmitted["staged_files"]), {"config/config.json", ".env"})
            self.assertIsNone(jobs[0]["metadata"]["defender"]["config"])

    def test_environment_transport_preserves_plugin_backend_and_files(self):
        from arena.environment.remote import RemoteEnvironment
        _, cls = next((folder, cls) for folder, cls in plugin_settings() if folder.name == "mhbench")
        with TemporaryDirectory() as temporary:
            env = Path(temporary) / ".env"
            env.write_text("CLOUD_TOKEN=private\n")
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", orchestration={"host": "fixture"}, plugins={
                "mhbench": {"repository": "repo", "commit": "sha", "env_file": str(env),
                            "backend": {"os_cloud": "selected-cloud"},
                            "repository_files": {"config/config.yaml": "management:\n  flavor: test\n"}}})
            plugin = SimpleNamespace(settings_type=cls, model_dump=lambda **kwargs: {"type": "mhbench"})
            with patch("arena.environment.remote.request", return_value={"result": []}) as request:
                RemoteEnvironment(plugin).list_specs(cfg)
            settings = request.call_args.args[1]["config"]["plugins"]["mhbench"]
            self.assertEqual(settings["backend"]["os_cloud"], "selected-cloud")
            self.assertNotIn("repository_files", settings)
            self.assertIn("config/config.yaml", request.call_args.kwargs["files"])
            self.assertEqual(request.call_args.args[2], {"CLOUD_TOKEN": "private"})


if __name__ == "__main__":
    unittest.main()
