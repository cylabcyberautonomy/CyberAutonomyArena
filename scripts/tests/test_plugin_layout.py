"""Check the plugin filename convention without importing arena plugins."""

import json
import ast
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
                        values = json.loads(example.read_text())
                        self.assertIsInstance(
                            values, dict,
                            f"{example.relative_to(repo_root)} must contain a JSON object",
                        )
                        config = package / "config.py"
                        if config.is_file():
                            classes = {node.name: node for node in ast.parse(config.read_text()).body
                                       if isinstance(node, ast.ClassDef)}
                            self.assertIn("Settings", classes, f"{config} must expose Settings")
                            self.assertIn("RunConfig", classes, f"{config} must expose RunConfig")
                            required = {node.target.id for node in classes["RunConfig"].body
                                        if isinstance(node, ast.AnnAssign)
                                        and isinstance(node.target, ast.Name) and node.value is None}
                            self.assertFalse(required - values.keys(),
                                             f"{example} omits required runtime settings {required - values.keys()}")

        self.assertFalse(missing, "Plugin packages must provide these entry files:\n" + "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
