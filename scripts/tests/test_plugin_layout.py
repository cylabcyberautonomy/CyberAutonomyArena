"""Check the plugin filename convention without importing arena plugins."""

import json
import pkgutil
import unittest
from pathlib import Path


class PluginLayoutTest(unittest.TestCase):
    def test_plugin_packages_have_entry_files(self):
        repo_root = Path(__file__).resolve().parents[2]
        missing = []
        for system in ("attacker", "defender", "environment"):
            plugins = repo_root / "arena" / system / "plugins"
            for module in pkgutil.iter_modules([str(plugins)]):
                if module.name == "base":
                    continue
                package = plugins / module.name
                for filename in ("plugin.py", "config.py", "example_config.json"):
                    entry = package / filename
                    if not module.ispkg or not entry.is_file():
                        missing.append(entry.relative_to(repo_root).as_posix())
                example = package / "example_config.json"
                if example.is_file():
                    with self.subTest(plugin=module.name):
                        self.assertIsInstance(
                            json.loads(example.read_text()), dict,
                            f"{example.relative_to(repo_root)} must contain a JSON object",
                        )

        self.assertFalse(missing, "Plugin packages must provide these entry files:\n" + "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
