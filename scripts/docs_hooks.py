"""MkDocs hooks: the parts of the documentation site that are read from the code, so that they stay correct.

Below `<!-- methods: attacker -->` is a table of the methods in that role's base class. It is kept in the file, because
agents read the files and not the website. `python scripts/docs_hooks.py` writes it again after a change to the class.
`<!-- plugins: attacker -->` becomes a table of that role's plugins.
A link that leaves docs/, such as ../README.md, opens the file on GitHub.
The old address of a page that moved leads to its new one.
"""
import ast
from pathlib import Path
import posixpath
import re

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("environment", "attacker", "defender")
MAX_DESCRIPTION = 100
MARKER = re.compile(r"<!-- (methods|plugins): (\w+) -->(?:\n\n\|[^\n]*(?:\n\|[^\n]*)*)?")
OUTSIDE_LINK = re.compile(r"\]\((\.\./[^)#\s]+)(#[^)\s]*)?\)")
# Used by the arena or by other code, never written by a plugin author.
NOT_FOR_PLUGINS = {"get_plugin", "registered_plugins", "refused_plugins", "handle_env_request"}

# Old address: the page that replaced it. Existing links and bookmarks depend on these, so keep them.
REDIRECTS = {
    "architecture": "guide/system-map", "attackers": "plugins/attacker", "dashboard": "run/dashboard",
    "defenders": "plugins/defender", "environments": "plugins/environment", "getting-started": "run/index",
    "lifecycle": "guide/lifecycle", "results": "run/results", "system-map": "guide/system-map",
    "understand/index": "manual/start", "understand/architecture": "guide/system-map",
    "understand/system-map": "guide/system-map", "understand/experiment-model": "manual/start",
    "understand/lifecycle": "guide/lifecycle", "understand/results": "run/results", "understand/glossary": "manual/start",
    "plugins/index": "manual/start", "plugins/conventions": "manual/start", "plugins/testing": "manual/start",
    "plugins/first-plugin": "plugins/defender", "understand/security": "manual/isolation",
    "security-model": "manual/isolation", "operate/index": "manual/operate",
}


def registered_classes(path):
    """Yield each class in a file that registers a plugin, with its config_type."""
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ClassDef):
            for keyword in node.keywords:
                if keyword.arg == "config_type" and isinstance(keyword.value, ast.Constant):
                    yield keyword.value.value, node


def collect_plugins(root=ROOT):
    """Return {role: [[name, description], ...]}. Raise a ValueError listing every plugin without a usable description."""
    plugins, problems = {}, []
    for role in ROLES:
        found = []
        for path in sorted((root / "arena" / role / "plugins").glob("*/*.py")):
            for name, node in registered_classes(path):
                description = (ast.get_docstring(node) or "").split("\n")[0].strip().rstrip(".")
                where = f"{path.relative_to(root)}:{node.lineno}"
                if not description:
                    problems.append(f"{where}: {role} plugin {name!r} has no description. Add a docstring to class "
                                    f"{node.name}; its first line is shown on the system map")
                elif len(description) > MAX_DESCRIPTION:
                    problems.append(f"{where}: the first docstring line of {role} plugin {name!r} has "
                                    f"{len(description)} characters. Shorten it to {MAX_DESCRIPTION} for the system "
                                    "map and put the rest after a blank line")
                found.append([name, description])
        plugins[role] = sorted(found)
    if problems:
        raise ValueError("\n".join(problems))
    return plugins


def _cell(text):
    return " ".join(text.split()).replace("|", "\\|").replace("<", "&lt;")


def _raises_not_implemented(method):
    return any(isinstance(node, ast.Raise) and "NotImplementedError" in ast.unparse(node) for node in ast.walk(method))


def plugin_methods(role, root=ROOT):
    """Return [(name, arguments, required, description, kind)] for the methods that a plugin of this role can write."""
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
        defaults = [None] * (len(item.args.args) - len(item.args.defaults)) + item.args.defaults
        arguments = [argument.arg + (f"={ast.unparse(default)}" if default else "")
                     for argument, default in zip(item.args.args, defaults) if argument.arg not in ("self", "cls")]
        kind = "async " if isinstance(item, ast.AsyncFunctionDef) else ""
        if any(ast.unparse(decorator) == "classmethod" for decorator in item.decorator_list):
            kind = "classmethod "
        methods.append((item.name, arguments, required, note + summary, kind))
    if problems:
        raise ValueError("\n".join(problems))
    return methods


def methods_table(role):
    rows = ["| Method | Required? | What it does |", "| --- | --- | --- |"]
    for name, arguments, required, text, kind in plugin_methods(role):
        rows.append(f"| `{kind}{name}({', '.join(arguments)})` | {'**Yes**' if required else 'No'} | {_cell(text)} |")
    return "\n".join(rows)


def plugins_table(role):
    rows = ["| Plugin | Description |", "| --- | --- |"]
    return "\n".join(rows + [f"| `{name}` | {_cell(text)} |" for name, text in collect_plugins()[role]])


def with_methods(markdown):
    """The page with its tables of methods as the code has them now."""
    return MARKER.sub(lambda match: match[0] if match[1] != "methods" or match[2] not in ROLES else
                      f"<!-- methods: {match[2]} -->\n\n{methods_table(match[2])}", markdown)


def expand(markdown, page):
    """Fill the markers in one page and point links that leave docs/ at GitHub."""
    tables = {"methods": methods_table, "plugins": plugins_table}

    def fill(match):
        if match[2] not in ROLES:
            raise ValueError(f"docs/{page}: <!-- {match[1]}: {match[2]} --> must name one of {', '.join(ROLES)}")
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



def write_redirects(site, directory_urls=True, redirects=None):
    """Write a page at each old address that opens the new one, at the same section if it still exists."""
    for old, new in (REDIRECTS if redirects is None else redirects).items():
        if directory_urls:
            old = old.removesuffix("/index")   # docs/plugins/index.md had the address /plugins/
            source, target = f"{old}/index.html", f"{new.removesuffix('/index')}/index.html"
            link = "../" * (old.count("/") + 1) + target.removesuffix("index.html")
        else:
            source, target = f"{old}.html", f"{new}.html"
            link = "../" * old.count("/") + target
        if not (site / target).is_file():
            raise ValueError(f"scripts/docs_hooks.py: REDIRECTS sends {old!r} to {new!r}, which is not a page. "
                             "Name the page that replaced it, as its path in docs/ without .md")
        if (site / source).exists():
            raise ValueError(f"scripts/docs_hooks.py: REDIRECTS has {old!r}, but docs/ has a page there. Remove one")
        (site / source).parent.mkdir(parents=True, exist_ok=True)
        (site / source).write_text(
            f'<!doctype html><html lang="en"><meta charset="utf-8"><title>Page moved</title>'
            f'<link rel="canonical" href="{link}"><meta name="robots" content="noindex">'
            f'<script>location.replace("{link}" + location.hash)</script>'
            f'<noscript><meta http-equiv="refresh" content="0; url={link}"></noscript>'
            f'<p>This page moved to <a href="{link}">its new address</a>.</p></html>\n')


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
        write_redirects(Path(config["site_dir"]), config["use_directory_urls"])
    except ValueError as error:
        _stop(error)


if __name__ == "__main__":
    for page in sorted((ROOT / "docs" / "plugins").glob("*.md")):
        page.write_text(with_methods(page.read_text()))
