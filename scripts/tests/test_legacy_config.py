"""Older arena config files must keep loading with their settings intact."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml
from pydantic import ValidationError

from arena import config as arena_config
from arena.config import ExperimentManagerConfig
from arena.attacker.plugins.incalmo_llm.config import Settings as IncalmoSettings
from arena.environment.plugins.mhbench.config import Settings as MHBenchSettings


class LegacyConfigTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        # Ignore any setup.yaml the developer has in the real plugin packages.
        for settings in (MHBenchSettings, IncalmoSettings):
            patcher = patch.object(settings, "package_directory", return_value=self.root / "plugin")
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, values, name="arena.yaml"):
        path = self.root / name
        path.write_text(yaml.safe_dump({"arena_host_ip": "10.0.0.1", **values}))
        return path

    def load(self, values):
        with self.assertLogs("arena", "WARNING") as logs:
            cfg = ExperimentManagerConfig.load(self.write(values))
        return cfg, "\n".join(logs.output)

    def test_previous_example_layout_keeps_its_backend_and_checkout(self):
        cfg, logs = self.load({
            "plugins": {"mhbench": {"checkout": "/opt/MHBench"}},
            "env_backend": {"os_cloud": "lab", "cloud_backend": "gcp", "gcp_relay_ip": "10.0.1.99"},
            "max_active_experiments": 3,
        })
        settings = MHBenchSettings.load(cfg)
        self.assertEqual(settings.directory(), Path("/opt/MHBench"))
        self.assertEqual((settings.backend.os_cloud, settings.backend.cloud_backend, settings.backend.gcp_relay_ip),
                         ("lab", "gcp", "10.0.1.99"))
        self.assertEqual(cfg.max_active_experiments, 3)
        self.assertIn("arena_vars.backend", logs)

    def test_flat_settings_reach_their_plugins(self):
        cfg, _ = self.load({
            "mhbench_dir": "/old/MHBench", "mhbench_python": "/old/python", "incalmo_llm_dir": "/old/Incalmo",
            "os_cloud": "flat", "mhbench_config": "config/config.gcp.yaml",
            "env_backend": {"os_cloud": "section"},
        })
        settings = MHBenchSettings.load(cfg)
        self.assertEqual((settings.directory(), settings.interpreter()), (Path("/old/MHBench"), Path("/old/python")))
        self.assertEqual(settings.backend.os_cloud, "section")
        self.assertEqual(settings.config_destination(), "config/config.gcp.yaml")
        self.assertEqual(IncalmoSettings.load(cfg).directory(), Path("/old/Incalmo"))

    def test_current_settings_win(self):
        cfg, _ = self.load({
            "mhbench_dir": "/old", "os_cloud": "old",
            "plugins": {"mhbench": {"checkout": "/new", "backend": {"os_cloud": "new"}}},
        })
        settings = MHBenchSettings.load(cfg)
        self.assertEqual((settings.directory(), settings.backend.os_cloud), (Path("/new"), "new"))

    def test_setup_file_reference_is_not_replaced_by_a_flat_path(self):
        cfg, logs = self.load({"mhbench_dir": "/old", "plugins": {"mhbench": "setup.yaml"}})
        self.assertEqual(cfg.plugins["mhbench"], str((self.root / "setup.yaml").resolve()))
        self.assertIn("Ignoring legacy setting mhbench_dir", logs)

    def test_single_config_file_becomes_a_native_input(self):
        cfg, _ = self.load({"plugins": {
            "mhbench": {"checkout": "/m", "config_file": "/private/mhbench.yaml"},
            "incalmo_llm": {"checkout": "/i", "config_file": "/private/i.json",
                            "config_destination": "config/other.json"},
        }})
        self.assertEqual(MHBenchSettings.load(cfg).config_files,
                         {"config/config.yaml": Path("/private/mhbench.yaml")})
        self.assertEqual(IncalmoSettings.load(cfg).config_files["config/other.json"], Path("/private/i.json"))

    def test_unknown_keys_and_backend_typos_are_still_rejected(self):
        for values in ({"max_active_experiment": 1}, {"env_backend": {"os_clod": "lab"}}):
            with self.subTest(values=values), self.assertRaises(ValidationError):
                ExperimentManagerConfig.load(self.write(values))

    def test_documented_but_unused_limit_does_not_block_startup(self):
        cfg, logs = self.load({"max_concurrent_experiments": 1})
        self.assertEqual(cfg.max_active_experiments, 25)
        self.assertIn("max_active_experiments", logs)

    def test_repository_root_config_is_used_only_without_the_current_one(self):
        current, legacy = self.root / "config" / "config.yaml", self.write({}, "config.yaml")
        with patch.object(arena_config, "_DEFAULT_CONFIG_PATH", current), \
                patch.object(arena_config, "_LEGACY_CONFIG_PATH", legacy):
            with self.assertLogs("arena", "WARNING"):
                self.assertEqual(arena_config._default_config_path(), legacy)
            current.parent.mkdir()
            current.write_text("{}")
            self.assertEqual(arena_config._default_config_path(), current)
            current.unlink()
            legacy.unlink()
            self.assertEqual(arena_config._default_config_path(), current)


if __name__ == "__main__":
    unittest.main()
