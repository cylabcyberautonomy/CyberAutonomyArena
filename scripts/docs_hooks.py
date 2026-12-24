"""MkDocs hooks: the parts of the documentation site that are read from the code, so that they stay correct.

`<!-- methods: attacker -->` becomes a table of the methods in that role's base class.
`<!-- plugins: attacker -->` becomes a table of that role's plugins.
A link that leaves docs/, such as ../README.md, opens the file on GitHub.
The system map is built into the site.
"""
import ast
import os
from pathlib import Path
import posixpath
import re
import sys

sys.path.insert(0, str(Path(__file__).parent))
import build_system_map  # noqa: E402

ROOT = build_system_map.ROOT
MARKER = re.compile(r"<!-- (methods|plugins): (\w+) -->")
OUTSIDE_LINK = re.compile(r"\]\((\.\./[^)#\s]+)(#[^)\s]*)?\)")
# Used by the arena or by other code, never written by a plugin author.
NOT_FOR_PLUGINS = {"get_plugin", "registered_plugins", "handle_env_request"}


def _cell(text):
    return " ".join(text.split()).replace("|", "\\|").replace("<", "&lt;")


def _raises_not_implemented(method):
    return any(isinstance(node, ast.Raise) and "NotImplementedError" in ast.unparse(node) for node in ast.walk(method))


def plugin_methods(role, root=ROOT):
    """Return [(name, arguments, required, description)] for the methods that a plugin of this role can write."""
    path = root / "arena" / role / "plugins" / "base.py"
    owner = next(node for node in ast.parse(path.read_text()).body
                 if isinstance(node, ast.ClassDef) and node.name == f"{role.capitalize()}Plugin")
    methods, problems = [], []
    for item in owner.body:
        if (not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) or item.name.startswith(("_", "run_"))
                or item.name in NOT_FOR_PLUGINS):
            continue
        text = ast.get_docstring(item) or ""
        label = re.match(r"(REQUIRED|OPTIONAL)\b\s*(\((?:[^()]|\([^()]*\))*\))?\.?\s*", text)
        if role != "environment" and label is None:
            continue   # a framework method, which plugins do not write
        if not text:
            problems.append(f"{path.relative_to(root)}:{item.lineno}: {item.name}() needs a docstring, which the "
                            "documentation shows to plugin authors")
        required = label[1] == "REQUIRED" if label else _raises_not_implemented(item)
        note = f"{label[2][1].upper()}{label[2][2:-1]}. " if label and label[2] else ""
        summary = (text[label.end():] if label else text).split("\n\n")[0]
        arguments = [argument.arg for argument in item.args.args if argument.arg not in ("self", "cls")]
        methods.append((item.name, arguments, required, note + summary))
    if problems:
        raise ValueError("\n".join(problems))
    return methods


def methods_table(role):
    rows = ["| Method | Required? | What it does |", "| --- | --- | --- |"]
    for name, arguments, required, text in plugin_methods(role):
        rows.append(f"| `{name}({', '.join(arguments)})` | {'**Yes**' if required else 'No'} | {_cell(text)} |")
    return "\n".join(rows)


def plugins_table(role):
    rows = ["| Plugin | Description |", "| --- | --- |"]
    return "\n".join(rows + [f"| `{name}` | {_cell(text)} |" for name, text in build_system_map.collect_plugins()[role]])


def expand(markdown, page):
    """Fill the markers in one page and point links that leave docs/ at GitHub."""
    tables = {"methods": methods_table, "plugins": plugins_table}

    def fill(match):
        if match[2] not in build_system_map.ROLES:
            raise ValueError(f"docs/{page}: {match[0]} must name one of {', '.join(build_system_map.ROLES)}")
        return tables[match[1]](match[2])

    def outside(match):
        target = posixpath.normpath(posixpath.join("docs", posixpath.dirname(page), match[1]))
        if target.startswith("docs/"):
            return match[0]
        if not (ROOT / target).exists():
            raise ValueError(f"docs/{page}: the link to {match[1]} is broken, because {target} does not exist")
        kind = "tree" if (ROOT / target).is_dir() else "blob"
        return f"](https://github.com/cylabcyberautonomy/CyberAutonomyArena/{kind}/master/{target}{match[2] or ''})"

    return OUTSIDE_LINK.sub(outside, MARKER.sub(fill, markdown))


def _stop(error):
    from mkdocs.exceptions import PluginError
    raise PluginError(str(error)) from error


def on_page_markdown(markdown, page, **_):
    try:
        return expand(markdown, page.file.src_uri)
    except ValueError as error:
        _stop(error)


def on_post_build(config, **_):
    try:
        page = build_system_map.build(build_system_map.PAGE.read_text(), build_system_map.collect_plugins(),
                                      os.environ.get("GITHUB_SHA", "local copy")[:12])
    except ValueError as error:
        _stop(error)
    output = Path(config["site_dir"]) / "system-map" / "index.html"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page)
