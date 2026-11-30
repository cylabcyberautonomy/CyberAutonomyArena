"""Read and stage private upstream-repository configuration as data."""
from pathlib import Path, PurePosixPath

import yaml


def destination_path(value: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or ".." in path.parts or "\\" in value
            or not path.parts or path.parts[0] in (".git", ".venv")):
        raise ValueError("Repository config destinations must stay inside the plugin checkout")
    return path.as_posix()


def source_files(settings, environment=None) -> dict[str, bytes]:
    from .secret_environment import env_bytes
    sources = dict(settings.config_files)
    if settings.config_file is not None:
        destination = destination_path(settings.config_destination)
        if destination in sources:
            raise ValueError("config_file and config_files select the same destination")
        sources[destination] = settings.config_file
    files = {}
    for destination, source in sources.items():
        destination = destination_path(destination)
        path = Path(source).expanduser()
        if not path.is_file():
            raise ValueError(f"Repository config file does not exist: {path}")
        content = path.read_bytes()
        try:
            content.decode("utf-8")
        except UnicodeError:
            raise ValueError(f"Repository config must be a UTF-8 text file: {path}") from None
        files[destination] = content
    if settings.env_file is not None or settings.environment:
        if ".env" in files:
            raise ValueError("Use env_file for .env rather than config_files")
        files[".env"] = env_bytes(settings.resolved_environment() if environment is None else environment)
    return files


def redaction_values(content: bytes) -> list[str]:
    text = content.decode("utf-8")
    values = [text]
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        parsed = None

    def collect(value):
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)
    collect(parsed)
    return values


def materialize(settings, root: Path):
    from .secret_environment import stage_repository_file
    if settings.staged_files is None:
        files = source_files(settings)
    else:
        files = {destination_path(name): Path(path).read_bytes()
                 for name, path in settings.staged_files.items()}
    for name, content in files.items():
        target = root / name
        if not target.resolve().is_relative_to(root.resolve()) or target.is_symlink():
            raise ValueError("Repository config destination escapes the plugin checkout")
        stage_repository_file(target, content)
