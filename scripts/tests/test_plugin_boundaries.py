"""Enforce public plugin imports and keep registry storage in plugin bases."""

import ast
from importlib.util import resolve_name
from pathlib import Path
import unittest


class PluginBoundariesTest(unittest.TestCase):
    def test_plugin_boundaries(self):
        root = Path(__file__).resolve().parents[2]
        problems = []
        systems = ("attacker", "defender", "environment")
        bases = {f"arena/{system}/plugins/base.py" for system in systems}
        for path in sorted((root / "arena").rglob("*.py")):
            relative = path.relative_to(root)
            package = ".".join(relative.parent.parts)
            tree = ast.parse(path.read_text(), filename=str(relative))
            for node in ast.walk(tree):
                location = f"{relative}:{getattr(node, 'lineno', 1)}"
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Attribute)
                        and node.func.value.attr in ("attacker", "defender")
                        and node.func.attr in ("setup", "start", "stop", "teardown", "collect_logs", "run")):
                    problems.append(f"{location} use lifecycle wrappers to preserve remote execution")
                if isinstance(node, ast.Attribute) and node.attr == "_registry":
                    if relative.as_posix() not in bases:
                        problems.append(f"{location} use the public registry methods")
                if isinstance(node, ast.Import):
                    imports = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    module = resolve_name("." * node.level + (node.module or ""), package)
                    imports = [f"{module}.{alias.name}" for alias in node.names]
                else:
                    continue
                for imported in imports:
                    for system in systems:
                        prefix = f"arena.{system}.plugins"
                        if imported != prefix and not imported.startswith(prefix + "."):
                            continue
                        inside_plugins = relative.parts[:3] == ("arena", system, "plugins")
                        own_infrastructure = (
                            relative.parts[:2] == ("arena", system)
                            and (imported == prefix or imported.startswith(prefix + ".base."))
                        )
                        if not inside_plugins and not own_infrastructure:
                            problems.append(f"{location} import from arena.{system} public exports")
        self.assertFalse(problems, "\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
