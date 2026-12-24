"""Mistakes in plugin code that the arena cannot refuse while it runs, checked for every plugin.

arena/plugin_leftovers.py already removes what a plugin leaves on its VM. These rules cover what it cannot see:
an error the plugin hides, a command that finds itself, and a hook the arena never calls.
Each was first found by reading a plugin. To fix a report, follow the text it prints.
"""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
CLEANUP = re.compile(r"_*(stop|teardown|tear_down|collect|close|cleanup|clean_up|remove)(_|$)")
FIND_BY_COMMAND = re.compile(r"""\bp(?:kill|grep)\s+(?:-\S+\s+)*?-\w*f\w*\s+(?:"([^"]+)"|'([^']+)'|([^\s;|&'"]+))""")
# Called by tests, by people or by the environment plugins instead of by the arena.
NOT_CALLED_BY_ARENA = {"example_prepared", "refused_plugins", "requested_attacker_box",
                       "requested_defender_box"}


def catches_everything(handler):
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(item is None or getattr(item, "id", "") in ("Exception", "BaseException") for item in types)


def does_nothing(handler):
    return all(isinstance(item, (ast.Pass, ast.Continue))
               or isinstance(item, ast.Return) and (item.value is None or ast.unparse(item.value) == "None")
               for item in handler.body)


def hidden_errors(source):
    """(line, how to fix it) for each place that hides an error."""
    problems, tree = {}, ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and catches_everything(node) and does_nothing(node):
            problems[node.lineno] = "hides every error; name the errors you expect, or report it"
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or not CLEANUP.match(function.name):
            continue
        for node in ast.walk(function):
            if (isinstance(node, ast.ExceptHandler) and catches_everything(node)
                    and not any(isinstance(item, ast.Raise) for item in ast.walk(node))):
                problems[node.lineno] = f"{function.name}() must raise when it fails, so that the run is not certified"
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r"\|\|\s*true\b", node.value):
                problems[node.lineno] = f"{function.name}() ignores a failed command; drop '|| true' and check the exit code"
    return sorted(problems.items())


def finds_itself(text):
    """pkill -f and pgrep -f patterns that also match the shell that runs them. On Linux that shell is then killed,
    or is taken for the program that was looked for."""
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in FIND_BY_COMMAND.finditer(line):
            pattern = next(group for group in match.groups() if group)
            if re.search(pattern, line):
                problems.append((number, f"'{pattern}' also matches the shell that runs it; "
                                         f"write [{pattern[0]}]{pattern[1:]}, or match the exact name with -x"))
    return problems


def uncalled_hooks(base, arena):
    """Public methods of a plugin base that no arena code calls."""
    used = {node.attr for source in arena for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Attribute)}
    used |= {node.value for source in arena for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Constant) and isinstance(node.value, str)}   # getattr(plugin, operation)
    return sorted(item.name for owner in ast.parse(base).body
                  if isinstance(owner, ast.ClassDef) and owner.name.endswith("Plugin") for item in owner.body
                  if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_")
                  and item.name not in used | NOT_CALLED_BY_ARENA)


class PluginCleanupRulesTest(unittest.TestCase):
    maxDiff = None

    def scan(self, suffixes, check):
        found = [f"{path.relative_to(ROOT)}:{line}: {problem}"
                 for path in sorted((ROOT / "arena").glob("*/plugins/**/*")) if path.suffix in suffixes
                 for line, problem in check(path.read_text())]
        self.assertEqual(found, [])

    def test_no_plugin_hides_an_error(self):
        self.scan({".py"}, hidden_errors)

    def test_no_command_finds_itself(self):
        # A .sh file is run by its name, so its text is not part of any command line.
        self.scan({".py", ".yml", ".yaml"}, finds_itself)

    def test_the_arena_calls_every_hook_it_offers(self):
        files = [path for path in (ROOT / "arena").rglob("*.py")
                 if "plugins" not in path.relative_to(ROOT).parts or path.match("*/plugins/base.py")]
        arena = [path.read_text() for path in files]
        for path in sorted((ROOT / "arena").glob("*/plugins/base.py")):
            with self.subTest(path.parts[-3]):
                self.assertEqual(uncalled_hooks(path.read_text(), arena), [],
                                 "The arena never calls these hooks, so a plugin that writes them gets nothing. "
                                 "Call them from the arena or delete them")


class RulesCatchMistakesTest(unittest.TestCase):
    def test_hidden_errors(self):
        hiding = "def {}():\n    try:\n        work()\n    except {}:\n        {}\n"
        for name, error, body, bad in (
                ("poll", "Exception", "pass", True), ("poll", "(OSError, Exception)", "return None", True),
                ("poll", "OSError", "pass", False), ("poll", "Exception", "log()", False),
                ("teardown", "Exception", "log()", True), ("_stop_tunnel", "Exception", "log()", True),
                ("teardown", "Exception", "raise RuntimeError()", False), ("teardown", "ProcessLookupError", "pass", False)):
            with self.subTest(name=name, error=error, body=body):
                self.assertEqual(bool(hidden_errors(hiding.format(name, error, body))), bad)
        self.assertTrue(hidden_errors("def teardown():\n    run('docker rm -f c2 || true')\n"))

    def test_commands_that_find_themselves(self):
        for command, bad in (("pgrep -f splunkd", True), ("pkill -f 'my server'; echo done", True),
                             ("pkill -9 -f /tmp/implant", True), ("pgrep -f '[s]plunkd'", False),
                             ("pkill -x splunkd", False), ("pkill -f '[c]airn serve|[c]airn dispatch'", False)):
            with self.subTest(command):
                self.assertEqual(bool(finds_itself(command)), bad)

    def test_a_hook_nobody_calls(self):
        base = "class ExamplePlugin:\n    def setup(self): ...\n    def sweep(self): ...\n"
        self.assertEqual(uncalled_hooks(base, [base, "plugin.setup()"]), ["sweep"])


if __name__ == "__main__":
    unittest.main()
