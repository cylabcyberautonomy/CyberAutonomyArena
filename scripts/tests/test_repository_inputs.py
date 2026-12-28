"""Private repository config files survive transport, fresh clones, and cleanup correctly."""
import base64
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.plugin_config import PluginSettings, ExternalCodeSettings
from arena.repository_inputs import source_files, materialize
from arena import secret_environment as secrets
from arena import remote, remote_agents


class Settings(ExternalCodeSettings):
    plugin_key = "input_test"


class NativeSettings(PluginSettings):
    plugin_key = "input_test"


class RepositoryInputsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = self.root / "private-config.yaml"
        self.config.write_text('{"database": {"password": "CONFIG_ONLY_TEST_SECRET_83746"}}\n')
        self.env = self.root / "private.env"
        self.env.write_text('TEST_TOKEN=ENV_ONLY_TEST_SECRET_83746\nLITERAL="$(must-not-execute)"\n')
        self.addCleanup(secrets.cleanup)

    def test_config_and_env_are_injected_after_every_fresh_clone(self):
        source = self.root / "source"
        source.mkdir()
        (source / ".gitignore").write_text("config/config.json\n.env\n")
        subprocess.run(["git", "init", "-q", str(source)], check=True)
        subprocess.run(["git", "-C", str(source), "add", ".gitignore"], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture"], check=True)
        commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        target = self.root / "checkout"
        settings = Settings(repository=str(source), commit=commit, checkout=target,
                            config_files={"config/config.json": self.config}, env_file=self.env)
        with patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}):
            for attempt in range(2):
                with self.subTest(clone=attempt):
                    settings.prepare()
                    self.assertEqual((target / "config/config.json").read_bytes(), self.config.read_bytes())
                    self.assertEqual((target / "config/config.json").stat().st_mode & 0o777, 0o600)
                    self.assertEqual(secrets.read_env(target / ".env")["LITERAL"], "$(must-not-execute)")
                    secrets.cleanup()
                    self.assertFalse((target / "config/config.json").exists())
                    self.assertFalse((target / ".env").exists())
                    shutil.rmtree(target)

    def test_existing_config_is_restored_with_original_permissions(self):
        root = self.root / "existing"
        target = root / "config/config.json"
        target.parent.mkdir(parents=True)
        target.write_text("original configuration")
        target.chmod(0o640)
        settings = NativeSettings(config_files={"config/config.json": self.config})
        materialize(settings, root)
        # A plugin can independently mark this file as secret; restoration must still win.
        secrets.register_secret_file(target, target.read_bytes())
        secrets.cleanup()
        self.assertEqual(target.read_text(), "original configuration")
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_multiple_files_and_native_plugin_directory(self):
        source = self.root / "native-source"
        source.mkdir()
        settings = Settings(checkout=self.root / "native", source_checkout=source, env_file=self.env,
                                  config_files={"settings/full.yaml": self.config})
        with patch.dict(os.environ, {"ARENA_REMOTE_WORKER": "1"}):
            settings.prepare()
        self.assertEqual((settings.directory() / "settings/full.yaml").read_bytes(), self.config.read_bytes())
        self.assertTrue((settings.directory() / ".env").is_file())

    def test_actor_snapshot_keeps_original_file_contents(self):
        cfg = SimpleNamespace(output_dir=self.root / "output")
        settings = NativeSettings(config_files={"config/config.json": self.config}, env_file=self.env)
        expected = self.config.read_bytes()
        remote_agents.snapshot_environment("queued", cfg, "attacker", settings)
        self.config.write_text("changed: after-submission\n")
        snapshot = json.loads(remote_agents.environment_snapshot_path("queued", cfg, "attacker").read_text())
        self.assertEqual(base64.b64decode(snapshot["files"]["config/config.json"]), expected)

    def test_missing_input_and_path_escape_are_rejected(self):
        with self.assertRaises(ValueError):
            source_files(NativeSettings(config_files={"config/config.json": self.root / "missing"}))
        for destination in ("../escape.yaml", "/tmp/escape.yaml", ".git/config"):
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                NativeSettings(config_files={destination: self.config})
        root = self.root / "repo"
        root.mkdir()
        (root / "config").symlink_to(self.root)
        with self.assertRaises(ValueError):
            materialize(NativeSettings(config_files={"config/config.json": self.config}), root)

    def test_private_config_is_excluded_from_adapter_bundle(self):
        package = self.root / "arena"
        package.mkdir()
        (package / "remote.py").write_text("# adapter source\n")
        private = package / "operator.yaml"
        private.write_bytes(self.config.read_bytes())
        cfg = SimpleNamespace(plugins={"one": {"config_files": {"operator.yaml": str(private)}, "env_file": str(self.env)}})
        with patch.object(remote, "__file__", str(package / "remote.py")):
            _, content = remote._bundle(secrets.environment_files(cfg))
        with tarfile.open(fileobj=io.BytesIO(content)) as archive:
            self.assertNotIn("arena/operator.yaml", archive.getnames())

    def test_private_values_are_redacted(self):
        settings = NativeSettings(config_files={"config/config.yaml": self.config})
        materialize(settings, self.root / "repo")
        self.assertNotIn("CONFIG_ONLY_TEST_SECRET_83746", secrets.redactor.text("CONFIG_ONLY_TEST_SECRET_83746"))

    def test_config_redaction_preserves_execution_evidence_fields(self):
        self.config.write_text('ssh_user: root\ndatabase:\n  password: CONFIG_ONLY_TEST_SECRET_83746\n')
        materialize(NativeSettings(config_files={"config/config.yaml": self.config}), self.root / "repo")
        output = self.root / "output"
        output.mkdir()
        path = output / "execution_host.json"
        path.write_text(json.dumps({"adapter_root": "/opt/arena/adapters/test", "role": "orchestration",
                                    "diagnostic": "CONFIG_ONLY_TEST_SECRET_83746"}))
        secrets.sanitize_tree(output)
        evidence = json.loads(path.read_text())
        self.assertEqual(evidence["adapter_root"], "/opt/arena/adapters/test")
        self.assertEqual(evidence["role"], "orchestration")
        self.assertNotIn("CONFIG_ONLY_TEST_SECRET_83746", path.read_text())

    def test_structured_config_does_not_redact_json_syntax_from_logs(self):
        from arena.repository_inputs import redaction_values
        document = json.dumps({"hosts": [{"name": "host0"}], "api_token": "PRIVATE_728194"}, indent=2)
        redactor = secrets.Redactor(redaction_values(document.encode()))
        event = json.dumps({"hops": ["host0", "host1"], "diagnostic": "PRIVATE_728194"})
        record = json.loads(redactor.text(event))
        self.assertEqual(record["hops"], ["host0", "host1"])
        self.assertEqual(record["diagnostic"], "[REDACTED]")
