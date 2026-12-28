"""Catch plugin code the arena never calls, so a plugin cannot be reported ready without doing its work.

Velociraptor once deployed itself in provision_box(), a hook the arena had stopped calling. The base setup()
then did nothing, so the defender was reported ready with nothing installed. arena/plugin_contract.py now refuses
a plugin that lacks a step or takes its arguments in another order. What it cannot see is a leftover method that
nothing calls, so this check reads every registered plugin for those.
"""
import ast
import importlib
import inspect
from pathlib import Path
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]


def plugin_bases():
    """{system: base class} for every arena/<system>/plugins/base.py."""
    bases = {}
    for path in sorted((ROOT / "arena").glob("*/plugins/base.py")):
        system = path.parts[-3]
        importlib.import_module(f"arena.{system}.plugins")
        module = importlib.import_module(f"arena.{system}.plugins.base")
        bases[system] = getattr(module, f"{system.capitalize()}Plugin")
    return bases


def registered():
    return [(system, base, name, cls) for system, base in plugin_bases().items()
            for name, cls in base.registered_plugins().items() if not name.startswith("_")]


def own_classes(cls, base):
    """The plugin's class and any parents it has below the shared base, most specific first."""
    return [item for item in cls.__mro__ if issubclass(item, base) and item is not base]


def names_used(tree):
    """Names read or called in the code. Strings count only as getattr() arguments, not in comments or messages."""
    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            used.add(node.attr)
        elif isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
            used.update(arg.value for arg in node.args[1:2]
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str))
    return used


def uncalled_methods(cls, base):
    """Methods that no base-class hook reaches, directly or through the plugin's other methods."""
    methods, reached = {}, set()
    for owner in own_classes(cls, base):
        module = ast.parse(Path(inspect.getfile(owner)).read_text())
        for node in module.body:
            if not isinstance(node, ast.ClassDef):
                reached |= names_used(node)      # helpers and tables beside the class
        body = ast.parse(textwrap.dedent(inspect.getsource(owner))).body[0].body
        for node in body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                reached |= names_used(node)
                continue
            methods.setdefault(node.name, []).append(node)
            # Pydantic validators and serializers run by themselves. A property is data, not a step to run.
            decorators = set().union(*(names_used(item) for item in node.decorator_list))
            if (hasattr(base, node.name) or node.name.startswith("__")
                    or any(word in item for item in decorators
                           for word in ("validator", "serializer", "property"))):
                reached.add(node.name)
    pending, visited = [name for name in methods if name in reached], set()
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        for node in methods[name]:
            pending.extend(names_used(node) & methods.keys())
    return sorted(methods.keys() - visited)


class PluginLifecycleTest(unittest.TestCase):
    def test_plugins_are_discovered(self):
        for system, base in plugin_bases().items():
            with self.subTest(system=system):
                self.assertTrue(base.registered_plugins())

    def test_every_plugin_method_is_reachable_from_an_arena_hook(self):
        for system, base, name, cls in registered():
            with self.subTest(system=system, plugin=name):
                self.assertEqual(uncalled_methods(cls, base), [],
                                 f"The arena never calls these {name} methods. Call them from a hook that "
                                 f"{base.__name__} defines, or delete them")


class ChecksCatchMistakesTest(unittest.TestCase):
    """The checks themselves, on small plugins with the mistakes they exist for."""

    class Base:
        async def setup(self, experiment, cfg, access=None):
            return None

        def box_ingress(self):
            return {}

    class OldHook(Base):
        async def provision_box(self, experiment, cfg):
            self._install()

        def _install(self):
            return "provision_box"

    class Correct(Base):
        async def setup(self, experiment, cfg, access=None, extra=None):
            self._install()

        def _install(self):
            return None

    def test_a_hook_the_arena_does_not_call_is_reported_with_its_helpers(self):
        self.assertEqual(uncalled_methods(self.OldHook, self.Base), ["_install", "provision_box"])

    def test_a_correct_plugin_passes(self):
        self.assertEqual(uncalled_methods(self.Correct, self.Base), [])


if __name__ == "__main__":
    unittest.main()
