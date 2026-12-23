"""Catch plugin code the arena never calls, so a plugin cannot be reported ready without doing its work.

Velociraptor once deployed itself in provision_box(), a hook the arena had stopped calling. The base setup()
then did nothing, so the defender was reported ready with nothing installed. These checks read every registered
plugin, so a new plugin is covered without being added to a list.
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


def signature_problems(cls, base):
    """Hooks whose arguments differ from the base, where a value could land in the wrong parameter."""
    problems = []
    for name, original in vars(base).items():
        if name.startswith("_") or not inspect.isroutine(getattr(base, name)):
            continue
        override = getattr(cls, name)
        if override is getattr(base, name) or getattr(override, "__func__", None) is getattr(
                getattr(base, name), "__func__", object()):
            continue
        wanted = list(inspect.signature(getattr(base, name)).parameters.values())
        actual = list(inspect.signature(override).parameters.values())
        flexible = {item.kind for item in actual} & {inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD}
        names = [item.name for item in actual]
        expected = [item.name for item in wanted]
        required = [item.name for item in actual[len(expected):]
                    if item.default is item.empty and item.kind not in flexible]
        if (not flexible and names[:len(expected)] != expected) or required:
            problems.append(f"{name}({', '.join(names)}) must start with ({', '.join(expected)}), "
                            "and any extra argument needs a default")
        if inspect.iscoroutinefunction(override) != inspect.iscoroutinefunction(getattr(base, name)):
            problems.append(f"{name}() must be {'async' if inspect.iscoroutinefunction(getattr(base, name)) else 'sync'}"
                            " like the base method")
    return problems


def readiness_problems(cls, base):
    """A defender without its own setup() cannot be created, so an experiment that selects it is rejected."""
    if "setup" in vars(base) and cls.setup is base.setup:
        return ["does not implement setup(), so no experiment can use it. "
                "Install and arm in setup(), and return only once that has worked"]
    return []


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

    def test_every_plugin_hook_takes_the_arguments_the_arena_passes(self):
        for system, base, name, cls in registered():
            with self.subTest(system=system, plugin=name):
                self.assertEqual(signature_problems(cls, base), [])

    def test_every_defender_arms_itself_in_setup(self):
        for system, base, name, cls in registered():
            if system != "defender":
                continue
            with self.subTest(plugin=name):
                self.assertEqual(readiness_problems(cls, base), [])

    def test_defender_base_has_no_default_setup(self):
        """A default setup() would report a defender ready that never armed."""
        self.assertIn("setup", plugin_bases()["defender"].__abstractmethods__)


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

    class Swapped(Base):
        async def setup(self, experiment, cfg, bastion_ip=None, access=None):
            return None

        async def box_ingress(self):
            return {}

    def test_a_hook_the_arena_does_not_call_is_reported_with_its_helpers(self):
        self.assertEqual(uncalled_methods(self.OldHook, self.Base), ["_install", "provision_box"])
        self.assertTrue(readiness_problems(self.OldHook, self.Base))

    def test_a_correct_plugin_passes(self):
        self.assertEqual(uncalled_methods(self.Correct, self.Base), [])
        self.assertEqual(signature_problems(self.Correct, self.Base), [])
        self.assertEqual(readiness_problems(self.Correct, self.Base), [])

    def test_shifted_arguments_and_wrong_async_are_reported(self):
        problems = signature_problems(self.Swapped, self.Base)
        self.assertEqual(len(problems), 2)
        self.assertIn("setup(self, experiment, cfg, bastion_ip, access)", problems[0])
        self.assertIn("must be sync", problems[1])


if __name__ == "__main__":
    unittest.main()
