"""Mistakes that reviewers once had to find by hand, and that the arena cannot refuse while it runs.

Each rule reads source text only. To fix a report, follow the text it prints. What the arena does refuse by itself is in
arena/plugin_contract.py, arena/experiment/guarantees.py and arena/experiment/leases.py.
"""
import ast
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]

# (file, part of the command): why the download cannot be checked against a published checksum. Keep this list short.
UNVERIFIED_DOWNLOADS = {
    ("arena/attacker/plugins/incalmo_llm/aux/start_incalmo.yml", "/file/download > /opt/splunkd"):
        "The experiment's own C2 server compiles this agent for each run, so nobody publishes a checksum",
    ("arena/attacker/plugins/incalmo_strategy/aux/start_incalmo.yml", "/file/download > /opt/splunkd"):
        "The experiment's own C2 server compiles this agent for each run, so nobody publishes a checksum",
}
# Clients whose experiments are meant to go on without them.
CLIENTS_WITHOUT_LEASE = {
    "arena/mcp_server/client.py": "A person starts these runs from a chat and expects them to outlive it",
}
# Modules that no test imports, because they only run as a separate program.
RUN_AS_A_PROGRAM = {
    "arena/env_exec.py": "secret_environment.py starts it by its file name",
    "arena/mcp_server/__main__.py": "`python -m arena.mcp_server` starts the server that test_mcp_interface.py tests",
}

FETCH = r"(?:curl|wget)\b"
RUNS_DOWNLOAD = re.compile(
    rf"\b{FETCH}[^;\n]*?\|\s*(?:sudo\s+)?(?:env\s+\S+\s+)*(?:ba|z|da)?(?:sh|python3?|perl|tar)\b"   # curl ... | sh
    rf"|\b(?:(?:ba|z|da)?sh|eval|source|python3?)\b[^;\n]*(?:\$\(|<\(|`)\s*{FETCH}")                  # sh -c "$(curl ...)"
CHECKS_SUM = re.compile(r"\bsha(?:256|384|512)sum\s+(?:\S+\s+)*?(?:-c|--check)\b|\bshasum\b[^\n;|]*\s(?:-c|--check)\b")
SAVES_FILE = re.compile(r"\s(?:-[a-zA-Z]*[oO]|--output|--remote-name|--output-document)(?:[\s=]+(\S+))?|[^>&\d]>>?\s*(?!&)(\S+)")
CLAIM = re.compile(r"(objective|goal)_(met|reached)|attack_succeeded|defended")


def command_text(node):
    """The text of a string expression, with {} for what is only known at run time. None if it is not a string."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(command_text(part) or "{}" for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return command_text(node.left)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = command_text(node.left), command_text(node.right)
        return None if left is None and right is None else (left or "{}") + (right or "{}")
    if isinstance(node, ast.IfExp):
        return f"{command_text(node.body) or '{}'}\n{command_text(node.orelse) or '{}'}"
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts and command_text(node.elts[0]) in ("curl", "wget"):
        return " ".join(command_text(item) or "{}" for item in node.elts)
    return None


def python_commands(tree):
    """(line, text) for every complete string expression, without docstrings."""
    found, pending = [], [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        text = command_text(node)
        if text is None:
            pending.extend(ast.iter_child_nodes(node))
        else:
            found.append((node.lineno, text))
    return found


def yaml_values(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from yaml_values(value)
    elif isinstance(node, list):
        for value in node:
            yield from yaml_values(value)
    elif isinstance(node, str):
        yield node


def yaml_modules(node):
    """(name, arguments) for every key of every mapping: an Ansible task names its module that way."""
    for item in (node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()):
        yield item
        yield from yaml_modules(item[1])


FIX = ("use arena.tooling.verified_download(), or pin the version and check it with `sha256sum -c` "
       "against the checksum its publisher lists")


def unverified_downloads(name, source):
    """(place, command, how to fix it) for each download whose content is not checked before it is used."""
    problems, suffix = [], Path(name).suffix
    if suffix == ".py":
        tree = ast.parse(source)
        scripts = [(f"line {line}", text) for line, text in python_commands(tree)]
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and "urlretrieve" in ast.unparse(node.func) and "hashlib" not in source:
                problems.append((f"line {node.lineno}", ast.unparse(node), f"saves a download unchecked; {FIX}"))
    elif suffix == ".sh":
        scripts = [("script", source)]
    else:
        documents = list(yaml.safe_load_all(source))
        scripts = [("task", text) for text in yaml_values(documents)]
        for module, arguments in yaml_modules(documents):
            module = str(module).rpartition(".")[2]
            if module == "get_url" and not (isinstance(arguments, dict) and arguments.get("checksum")):
                problems.append(("get_url", str(arguments), "give get_url the publisher's `checksum:`"))
            elif module == "unarchive" and isinstance(arguments, dict) and "://" in str(arguments.get("src")):
                problems.append(("unarchive", str(arguments), "download with get_url and `checksum:`, then unpack that file"))
    for place, text in scripts:
        text = re.sub(r"\\\n", " ", text)
        text = re.sub(r"(?m)^\s*#.*$", "", text)
        for match in RUNS_DOWNLOAD.finditer(text):
            problems.append((place, match[0].strip(), f"runs or unpacks a download unchecked; {FIX}"))
        for match in re.finditer(rf"\b{FETCH}[^;|\n]*", text):
            command = re.split(r"&&", match[0])[0]
            saved = [target.strip("\"'") for found in SAVES_FILE.finditer(command) for target in [found[1] or found[2] or "?"]]
            saves = [target for target in saved if target not in ("/dev/null", "-") and not target.startswith("%")]
            if command.startswith("wget") and not saved:
                saves = ["?"]
            if saves and not CHECKS_SUM.search(text, match.end()):
                problems.append((place, command.strip(), f"saves a download unchecked; {FIX}"))
    return problems


def claims_an_outcome(source):
    """Lines where a plugin gives an outcome a value before anything was observed."""
    lines = []
    for node in ast.walk(ast.parse(source)):
        pairs = []
        if isinstance(node, ast.Dict):
            pairs = [(command_text(key) if key else None, value) for key, value in zip(node.keys, node.values)]
        elif isinstance(node, ast.AnnAssign):
            pairs = [(getattr(node.target, "id", None), node.value)]
        elif isinstance(node, ast.arguments):
            named = [*node.posonlyargs, *node.args]
            pairs = [(item.arg, value) for item, value in zip(named[len(named) - len(node.defaults):], node.defaults)]
            pairs += [(item.arg, value) for item, value in zip(node.kwonlyargs, node.kw_defaults)]
        lines += [value.lineno for name, value in pairs
                  if name and CLAIM.fullmatch(name) and isinstance(value, ast.Constant) and isinstance(value.value, bool)]
    return sorted(lines)


def submits_without_lease(source):
    """Whether this client posts experiments but leaves the manager no way to notice that it is gone."""
    strings = [text for _, text in python_commands(ast.parse(source))]
    posts = "post" in source.lower() and any(re.search(r"/experiments(/batch)?$", text) for text in strings)
    return posts and not ("lease_seconds" in source and any(text.rstrip("/").endswith("/lease") for text in strings))


def imported(source, package):
    """Every module name that this source may import, given the package it is in."""
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names |= {item.name for item in node.names}
        elif isinstance(node, ast.ImportFrom):
            parts = package.split(".")[:len(package.split(".")) - node.level + 1] if node.level else []
            base = ".".join([*parts, *([node.module] if node.module else [])])
            names |= {base, *(f"{base}.{item.name}" for item in node.names)}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("arena."):
            names |= {node.value.rsplit(".", count)[0] for count in range(node.value.count("."))}   # patch("arena.x.y")
    return names


def untested_modules(modules, tests):
    """Modules that no test imports, directly or through the modules it does import. {name: (source, is a package)}"""
    seen, pending = set(), set().union(*(imported(source, "") for source in tests))
    while pending:
        name = pending.pop()
        if name in seen or name not in modules:
            continue
        seen.add(name)
        source, is_package = modules[name]
        pending |= imported(source, name if is_package else name.rpartition(".")[0])
        pending |= {name.rsplit(".", count)[0] for count in range(1, name.count(".") + 1)}
    return sorted(modules.keys() - seen)


def arena_files(*suffixes):
    return [(str(path.relative_to(ROOT)), path.read_text()) for path in sorted((ROOT / "arena").rglob("*"))
            if path.suffix in suffixes]


class ReviewRulesTest(unittest.TestCase):
    maxDiff = None

    def test_every_download_is_checked(self):
        # All of arena/, not only the plugins: the framework installs tools on the same machines.
        found, excused = [], set()
        for name, source in arena_files(".py", ".sh", ".yml", ".yaml"):
            for place, command, problem in unverified_downloads(name, source):
                excuse = next((key for key in UNVERIFIED_DOWNLOADS if key[0] == name and key[1] in command), None)
                if excuse:
                    excused.add(excuse)
                else:
                    found.append(f"{name}, {place}: `{command}` {problem}")
        self.assertEqual(found, [])
        self.assertEqual(UNVERIFIED_DOWNLOADS.keys() - excused, set(), "Delete these exceptions: nothing needs them")

    def test_no_plugin_assumes_an_outcome(self):
        found = [f"{name}:{line}: start this at None. The outcome is unknown until collected files show it, "
                 "and only the environment's judge_objective() decides it"
                 for name, source in arena_files(".py") if "/plugins/" in name for line in claims_an_outcome(source)]
        self.assertEqual(found, [])

    def test_every_client_submits_with_a_lease(self):
        found = {name for name, source in arena_files(".py") if submits_without_lease(source)}
        self.assertEqual(found - CLIENTS_WITHOUT_LEASE.keys(), set(),
                         "When this client dies, its experiments keep running. Submit them with lease_seconds and send "
                         "POST /experiments/{name}/lease while they are needed")
        self.assertEqual(CLIENTS_WITHOUT_LEASE.keys() - found, set(), "Delete these exceptions: nothing needs them")

    def test_every_module_is_reached_by_a_test(self):
        # Plugin packages are found at run time and have their own checks, so only framework modules count here.
        modules, paths = {}, {}
        for name, source in arena_files(".py"):
            path = Path(name)
            package = path.name == "__init__.py"
            module = ".".join((path.parent if package else path.with_suffix("")).parts)
            modules[module], paths[module] = (source, package), name
        tests = [path.read_text() for path in (ROOT / "scripts/tests").glob("test_*.py")]
        found = {paths[name] for name in untested_modules(modules, tests)}
        found = {name for name in found if not re.match(r"arena/\w+/plugins/\w+/", name)}
        self.assertEqual(found - RUN_AS_A_PROGRAM.keys(), set(), "No test imports these modules. Add tests for them")
        self.assertEqual(RUN_AS_A_PROGRAM.keys() - found, set(), "Delete these exceptions: tests reach them now")


class RulesCatchMistakesTest(unittest.TestCase):
    def test_downloads(self):
        url = "https://example.org/tool"
        for command, bad in (
                (f"curl -fsSL {url} | sh", True), (f"curl {url} | sudo bash -s -- -y", True), (f"wget -qO- {url} | tar xz", True),
                (f'sh -c "$(curl -fsSL {url})"', True), (f"bash <(curl -s {url})", True),
                (f"curl -fsSL {url} -o /tmp/tool && chmod +x /tmp/tool", True), (f"curl -s {url} > /opt/tool", True),
                (f"curl -LO {url}", True), (f"wget {url}", True), (f"curl -fsSL \\\n  -o tool {url}", True),
                (f"curl -o tool {url}; echo 'abc  tool' | sha256sum -c -", False),
                (f"echo 'abc  tool' | sha256sum -c -; curl -o tool {url}", True),
                (f"sha256sum tool; curl -o tool {url}; sha256sum tool", True),
                (f"curl -sf -o /dev/null {url}", False), (f"curl -s {url} | grep ready", False),
                (f"curl -s -o /dev/null -w '%{{http_code}}' {url} 2>/dev/null | grep -q 200", False)):
            with self.subTest(command):
                self.assertEqual(bool(unverified_downloads("x.sh", command)), bad)
                self.assertEqual(bool(unverified_downloads("x.py", f"run({command!r})")), bad)
                self.assertEqual(bool(unverified_downloads("x.yml", yaml.safe_dump([{"shell": command}]))), bad)
        self.assertTrue(unverified_downloads("x.py", f"run('set -e; ' + prefix + 'curl {url} ' f'| {{shell}} | sh')"))
        self.assertTrue(unverified_downloads("x.py", f"run(['curl', '-o', target, '{url}'])"))
        self.assertTrue(unverified_downloads("x.py", f"urllib.request.urlretrieve('{url}', target)"))
        self.assertFalse(unverified_downloads("x.py", f'"""Never `curl {url} | sh`."""\nrequests.get("{url}")'))
        task = [{"ansible.builtin.get_url": {"url": url, "dest": "/opt/tool"}}]
        self.assertTrue(unverified_downloads("x.yml", yaml.safe_dump(task)))
        task[0]["ansible.builtin.get_url"]["checksum"] = "sha256:abc"
        self.assertFalse(unverified_downloads("x.yml", yaml.safe_dump(task)))

    def test_assumed_outcomes(self):
        for source, bad in (("state = {'objective_met': False}", True), ("class S:\n    objective_met: bool = True", True),
                            ("def score(goal_reached=False): ...", True), ("state = {'objective_met': None}", False),
                            ("state = {'objective_met': bool(files)}", False), ("state = {'done': False}", False)):
            with self.subTest(source):
                self.assertEqual(bool(claims_an_outcome(source)), bad)

    def test_clients_without_a_lease(self):
        submit = "post(f'{url}/experiments', payload)"
        renew = "payload['lease_seconds'] = 60\npost(f'{url}/experiments/{name}/lease')"
        self.assertTrue(submits_without_lease(submit))
        self.assertTrue(submits_without_lease(submit + "\npayload['lease_seconds'] = 60"))
        self.assertFalse(submits_without_lease(submit + "\n" + renew))
        self.assertFalse(submits_without_lease("get(f'{url}/experiments/{name}')"))

    def test_modules_without_tests(self):
        modules = {"arena": ("", True), "arena.used": ("from . import helper", False), "arena.helper": ("", False),
                   "arena.bridge": ("from .used import x", False)}
        self.assertEqual(untested_modules(modules, ["from arena.used import x"]), ["arena.bridge"])
        self.assertEqual(untested_modules(modules, ["patch('arena.bridge.run')"]), [])


if __name__ == "__main__":
    unittest.main()
