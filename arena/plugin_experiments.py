"""Read and lint complete plugin configurations selected by file path."""
import argparse
import ast
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml

from .plugin_config import normalize_plugin_config, read_config_object


def lint_setup(path):
    """Check the repository link's syntax; do not contact remote servers during lint."""
    try:
        document = yaml.safe_load(path.read_text())
        repository = document.get("repository") if isinstance(document, dict) else None
        if (isinstance(repository, str) and "???" not in repository
                and not any(character.isspace() for character in repository)):
            url = urlsplit(repository)
            if (url.scheme in {"https", "http", "ssh", "git"} and url.hostname
                    and url.path.strip("/") and not url.query and not url.fragment):
                return []
            if "://" not in repository and re.fullmatch(r"[^/\s:@]+@[^/\s:]+:[^\s]+", repository):
                return []
    except (OSError, UnicodeError, ValueError, yaml.YAMLError):
        pass
    return [f"{path}: setup must include a repository URL (https://host/owner/repo.git or git@host:owner/repo.git)"]


def read_experiment_config(path):
    try:
        document = read_config_object(path.read_text(), path.name)
    except (OSError, UnicodeError, ValueError):
        raise ValueError(f"Cannot read plugin experiment config: {path}") from None
    try:
        return normalize_plugin_config(document)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from None


def load_experiment_config(directory, name):
    if not isinstance(name, str) or not name.strip() or Path(name).suffix.lower() not in {".json", ".yaml", ".yml"}:
        raise ValueError("experiment_config must be a path to a JSON or YAML config file")
    path = Path(name).expanduser()
    if not path.is_absolute():
        path = directory / path
    return read_experiment_config(path)


def lint_directory(directory):
    """Check setup links and experiment files without importing plugins or contacting upstreams."""
    failures = []
    if directory.parent.name == "plugins" and directory.parent.parent.name == "environment":
        failures.extend(lint_environment(directory))
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix not in {".json", ".yaml", ".yml"}:
            continue
        if path.name in {"setup.yaml", "example_setup.yaml"}:
            failures.extend(lint_setup(path))
            continue
        try:
            read_experiment_config(path)
        except ValueError as error:
            failures.append(f"{path}: {error}")
    return failures


def lint_environment(directory):
    """Require an environment adapter to expose explicit runtime config selection."""
    path = directory / "config.py"
    try:
        tree = ast.parse(path.read_text())
        settings = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Settings")
    except (OSError, UnicodeError, SyntaxError, StopIteration):
        return [f"{path}: environment must define Settings with an explicit config_argument and runtime_config_path()"]
    argument = None
    for node in settings.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "config_argument":
            argument = node.value.value if isinstance(node.value, ast.Constant) else None
    failures = []
    if not isinstance(argument, str) or not re.fullmatch(r"--[a-z][a-z0-9-]*", argument):
        failures.append(f"{path}: environment Settings must declare config_argument: ClassVar[str] = '--config' "
                        "(or its CLI's explicit config-path option) for parallel orchestration")
    if not any(isinstance(node, ast.FunctionDef) and node.name == "runtime_config_path" for node in settings.body):
        failures.append(f"{path}: environment Settings must implement runtime_config_path() for its private request config")
    return failures


def main():
    parser = argparse.ArgumentParser(description="Lint setup repository links and complete config/arena_vars objects")
    parser.add_argument("--directory", type=Path, help="Check one plugin configuration directory")
    args = parser.parse_args()
    directories = ([args.directory] if args.directory else
                   sorted(path.parent for path in Path(__file__).parent.glob("*/plugins/*/config.py")))
    if any(not directory.is_dir() for directory in directories):
        parser.error("--directory must identify an existing plugin configuration directory")
    failures = [failure for directory in directories for failure in lint_directory(directory)]
    for failure in failures:
        print(failure)
    if failures:
        parser.exit(1)
    print(f"Plugin setup and experiment configs passed lint in {len(directories)} directories.")


if __name__ == "__main__":
    main()
