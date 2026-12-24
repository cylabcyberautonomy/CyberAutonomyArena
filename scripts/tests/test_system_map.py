"""The published system map must list every plugin, with a description taken from the code."""
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_system_map import PAGE, build, collect_plugins  # noqa: E402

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

    def test_new_plugin_appears_on_the_page(self):
        plugins = self.collect('class New(Base, config_type="new_one"):\n    """Does </script> & more."""\n')
        page = build(PAGE.read_text(), plugins, "abc123")
        self.assertIn('["new_one", "Does \\u003c/script> & more"]', page)
        self.assertIn("commit abc123.", page)

    def test_missing_description_says_where_to_add_it(self):
        with self.assertRaisesRegex(ValueError, r"example/plugin\.py:1: attacker plugin 'new_one' .*docstring to class New"):
            self.collect('class New(Base, config_type="new_one"):\n    type: str\n')

    def test_long_description_is_refused(self):
        with self.assertRaisesRegex(ValueError, "Shorten it to 100"):
            self.collect(f'class New(Base, config_type="new_one"):\n    """{"x" * 101}"""\n')


if __name__ == "__main__":
    unittest.main()
