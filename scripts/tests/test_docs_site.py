"""The documentation must match the code: the tutorial's plugin runs, and the method tables are complete."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from docs_hooks import REDIRECTS, expand, plugin_methods, with_methods, write_redirects  # noqa: E402

TUTORIAL = ROOT / "docs" / "first-plugin.md"
PACKAGE_FILES = {"__init__.py", "config.py", "plugin.py", "runner.py", "example_setup.yaml", "example_config.json",
                 ".example.env"}
# Runs in its own process, so that the tutorial's plugin does not join the plugins the other tests see.
RUN_TUTORIAL = """
import asyncio, json, sys
from pathlib import Path
from types import SimpleNamespace
import arena.attacker.plugins as plugins
plugins.__path__.append(sys.argv[1])
import arena.attacker.plugins.hello_attacker
from arena.attacker import AttackerPlugin
folder, output = Path(sys.argv[1]) / "hello_attacker", Path(sys.argv[2])
options = json.loads((folder / "example_config.json").read_text())["config"]
plugin = AttackerPlugin.get_plugin("hello_attacker").model_validate({"type": "hello_attacker", **options, "command": "echo it-works"})
assert plugin.ui_schema()["config_type"] == "hello_attacker"
built = plugin.build_config("demo", None, plugin.example_prepared())
plugin.validate_built_config(built)
logs = output / "demo" / "attacker"
logs.mkdir(parents=True)
(logs / "attacker_config.json").write_text(json.dumps(built))
async def attack():
    process = await plugin.run(None, logs / "attacker_config.json", "demo", SimpleNamespace(output_dir=output))
    return await process.wait()
assert asyncio.run(attack()) == 0
print((logs / "attacker.log").read_text())
"""


class DocsSiteTest(unittest.TestCase):
    def test_tutorial_plugin_runs(self):
        files = dict(re.findall(r'^```\w+ title="([^"]+)"\n(.*?)^```', TUTORIAL.read_text(), re.M | re.S))
        self.assertEqual(set(files) - {"hello.yaml"}, PACKAGE_FILES)
        with TemporaryDirectory() as directory:
            package = Path(directory) / "plugins" / "hello_attacker"
            package.mkdir(parents=True)
            for name in PACKAGE_FILES:
                (package / name).write_text(files[name])
            result = subprocess.run(
                [sys.executable, "-c", RUN_TUTORIAL, str(package.parent), str(Path(directory) / "output")],
                cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, "The plugin in docs/first-plugin.md no longer works. Update the page "
                             f"to match the plugin contract:\n{result.stderr}")
            self.assertIn("it-works", result.stdout)

    def test_method_tables_mark_what_is_required(self):
        required = {role: {name for name, _, needed, *_ in plugin_methods(role) if needed}
                    for role in ("attacker", "defender", "environment")}
        self.assertEqual(required["attacker"], {"build_config", "ui_schema", "run", "setup", "teardown", "collect_logs",
                                                "box_request"})
        self.assertEqual(required["defender"], {"build_config", "ui_schema", "run", "setup", "teardown",
                                                "collect_logs", "box_ingress", "box_request"})
        self.assertLessEqual({"provision", "configure", "teardown", "attacker_credential"}, required["environment"])
        self.assertNotIn("add_host", required["environment"])

    def test_the_files_hold_the_current_method_tables(self):
        for role in ("attacker", "defender", "environment"):
            page = (ROOT / "docs" / "plugins" / f"{role}.md").read_text()
            self.assertIn(f"<!-- methods: {role} -->\n\n| Method |", page)
            self.assertTrue(page == with_methods(page), f"The table of methods in docs/plugins/{role}.md is out of date. "
                            "Run: python scripts/docs_hooks.py")

    def test_undocumented_method_says_where_to_add_it(self):
        with TemporaryDirectory() as directory:
            base = Path(directory) / "arena" / "environment" / "plugins" / "base.py"
            base.parent.mkdir(parents=True)
            base.write_text("class EnvironmentPlugin:\n    def provision(self):\n        pass\n")
            with self.assertRaisesRegex(ValueError, r"base\.py:2: provision\(\) needs a docstring"):
                plugin_methods("environment", Path(directory))

    def test_links_that_leave_the_docs(self):
        self.assertIn("/blob/master/README.md#quick-start)", expand("[a](../README.md#quick-start)", "index.md"))
        self.assertIn("/tree/master/arena/attacker)", expand("[a](../arena/attacker)", "index.md"))
        with self.assertRaisesRegex(ValueError, r"docs/index\.md: the link to \.\./gone\.md is broken"):
            expand("[a](../gone.md)", "index.md")

    def test_moved_pages_keep_their_old_address(self):
        for old, new in REDIRECTS.items():
            self.assertTrue((ROOT / "docs" / f"{new}.md").is_file(), new)
            self.assertFalse((ROOT / "docs" / f"{old}.md").exists(), old)
        with TemporaryDirectory() as directory:
            site = Path(directory)
            (site / "new" / "page").mkdir(parents=True)
            (site / "new" / "page" / "index.html").write_text("new")
            write_redirects(site, redirects={"old": "new/page"})
            self.assertIn('href="../new/page/"', (site / "old" / "index.html").read_text())
            write_redirects(site, redirects={"section/index": "new/page"})
            self.assertIn('href="../new/page/"', (site / "section" / "index.html").read_text())
            with self.assertRaisesRegex(ValueError, "'gone', which is not a page"):
                write_redirects(site, redirects={"other": "gone"})
            with self.assertRaisesRegex(ValueError, "docs/ has a page there"):
                write_redirects(site, redirects={"new/page": "new/page"})


if __name__ == "__main__":
    unittest.main()
