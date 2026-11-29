"""Check the plugin filename convention without importing arena plugins."""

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
                entry = plugins / module.name / "plugin.py"
                if not module.ispkg or not entry.is_file():
                    missing.append(entry.relative_to(repo_root).as_posix())

        self.assertFalse(missing, "Plugin packages must provide these entry files:\n" + "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
