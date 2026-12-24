#!/usr/bin/env python3
"""Build the system map page, filling its plugin lists from the plugin classes in the code.

    python3 scripts/build_system_map.py --output _site/system-map/index.html

Reads source files only, so it needs no installed dependencies.
"""
import argparse
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "system-map" / "index.html"
ROLES = ("environment", "attacker", "defender")
MAX_DESCRIPTION = 100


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


def build(page, plugins, commit):
    """Return the page with its two placeholders filled in."""
    # "<" is escaped so that no description can close the script element.
    values = {"/*PLUGINS*/{}": json.dumps(plugins, ensure_ascii=False).replace("<", "\\u003c"), "COMMIT_ID": commit}
    for placeholder, value in values.items():
        if page.count(placeholder) != 1:
            raise ValueError(f"{PAGE.relative_to(ROOT)} must contain {placeholder} exactly once. "
                             "This script replaces it when it builds the page")
        page = page.replace(placeholder, value)
    return page


def main():
    parser = argparse.ArgumentParser(description="Build the system map page.")
    parser.add_argument("--output", type=Path, required=True, help="where to write the page")
    parser.add_argument("--commit", default="local copy", help="commit shown in the page footer")
    arguments = parser.parse_args()
    try:
        page = build(PAGE.read_text(), collect_plugins(), arguments.commit[:12])
    except ValueError as error:
        raise SystemExit(f"Could not build the system map:\n{error}")
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(page)
    print(f"Wrote {arguments.output}")


if __name__ == "__main__":
    main()
