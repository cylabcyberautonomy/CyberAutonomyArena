"""The published system map must list every plugin, with a description taken from the code."""
import re
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from docs_hooks import collect_plugins, expand  # noqa: E402

from arena.attacker import AttackerPlugin  # noqa: E402
from arena.defender import DefenderPlugin  # noqa: E402
from arena.environment import EnvironmentPlugin  # noqa: E402


class SystemMapTest(unittest.TestCase):
    def collect(self, source):
        """Collect plugins from a temporary repository that holds one attacker plugin."""
        with TemporaryDirectory() as directory:
            package = Path(directory) / "arena" / "attacker" / "plugins" / "example"
            package.mkdir(parents=True)
            (package / "plugin.py").write_text(source)
            return collect_plugins(Path(directory))

    def test_every_registered_plugin_is_listed(self):
        plugins = collect_plugins()
        for role, base in (("environment", EnvironmentPlugin), ("attacker", AttackerPlugin),
                           ("defender", DefenderPlugin)):
            with self.subTest(role=role):
                shipped = {name for name, cls in base.registered_plugins().items()
                           if cls.__module__.startswith("arena.")}
                self.assertEqual({name for name, _ in plugins[role]}, shipped)

    def test_new_plugin_is_collected(self):
        self.assertEqual(self.collect('class New(Base, config_type="new_one"):\n    """Does a thing."""\n')["attacker"],
                         [["new_one", "Does a thing"]])

    def test_the_page_lists_the_plugins_of_every_role(self):
        page = expand((ROOT / "docs" / "understand" / "architecture.md").read_text(), "understand/architecture.md")
        for role, plugins in collect_plugins().items():
            for name, _ in plugins:
                self.assertIn(f"| `{name}` |", page, role)

    def test_the_diagrams_only_refer_to_things_that_exist(self):
        for name, steps in (("system-map", 9), ("experiment-model", 6)):
            with self.subTest(diagram=name):
                script = (ROOT / "docs" / "assets" / f"{name}.js").read_text()
                parts = {part: script[script.index(f"const {part}="):].split("\n};")[0] for part in ("N", "E")}
                ids = {part: set(re.findall(r"\b(\w+):\[", text)) for part, text in parts.items()}
                stages = re.findall(r"^\['.*','([\w ]+)','([\w ]*)'\],?$", script[script.index("const S="):], re.M)
                self.assertEqual(len(stages), steps)
                for boxes, arrows in stages:
                    self.assertLessEqual(set(boxes.split()), ids["N"])
                    self.assertLessEqual(set(arrows.split()), ids["E"])
                paths = [path for group in re.findall(r",\[('[^\]]*')\]\],?$", parts["N"], re.M)
                         for path in re.findall(r"'([^']+)'", group)]
                self.assertGreaterEqual(len(paths), len(ids["N"]))
                for path in paths:
                    if "<" not in path:
                        self.assertTrue((ROOT / path).exists(), f"docs/assets/{name}.js: {path} does not exist")

    def test_missing_description_says_where_to_add_it(self):
        with self.assertRaisesRegex(ValueError, r"example/plugin\.py:1: attacker plugin 'new_one' .*docstring to class New"):
            self.collect('class New(Base, config_type="new_one"):\n    type: str\n')

    def test_long_description_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Shorten it to 100"):
            self.collect(f'class New(Base, config_type="new_one"):\n    """{"x" * 101}"""\n')


if __name__ == "__main__":
    unittest.main()
