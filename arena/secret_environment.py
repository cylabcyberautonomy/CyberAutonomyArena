"""Parse plugin environments and redact credentials at output boundaries."""
from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
import shutil
import codecs
import hashlib
import shlex
import sys
from contextlib import contextmanager
from urllib.parse import quote, quote_plus, urlsplit, unquote

from dotenv import dotenv_values


def read_env(path: Path | str | None) -> dict[str, str]:
    if path is None:
        return {}
    source = Path(path).expanduser()
    if not source.is_file():
        raise ValueError(f"Environment file does not exist: {source}")
    # dotenv syntax is data. Shell commands and variable interpolation are never evaluated.
    try:
        content = source.read_text()
    except (OSError, UnicodeError):
        raise ValueError(f"Cannot read environment file: {source}") from None
    from dotenv.parser import parse_stream
    for binding in parse_stream(io.StringIO(content)):
        if binding.error:
            raise ValueError(f"Invalid environment file {source}, line {binding.original.line}")
    return {key: value for key, value in dotenv_values(stream=io.StringIO(content), interpolate=False).items()
            if value is not None}


def env_bytes(values: dict[str, str]) -> bytes:
    for key, value in values.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError(f"Invalid environment variable name {key!r}")
        if "\0" in value:
            raise ValueError(f"Environment variable {key!r} contains a NUL character")
    # dotenv recognizes its own escape set, which differs from JSON for control characters.
    def quoted(value):
        value = value.replace('\\', '\\\\').replace('"', '\\"')
        for character, escape in zip("\a\b\f\n\r\t\v", "abfnrtv"):
            value = value.replace(character, "\\" + escape)
        return '"' + value + '"'
    return "".join(f"{key}={quoted(value)}\n"
                   for key, value in values.items()).encode()


def environment_files(cfg):
    """Keep setup files and private repository inputs outside adapter bundles."""
    import yaml
    files = []
    defaults = Path(__file__).parent.glob("*/plugins/*/setup.yaml")
    legacy = Path(__file__).parent.glob("*/plugins/*/repository.yaml")
    sources = [*defaults, *legacy, *cfg.plugins.values()]
    for source in sources:
        parent = Path.cwd()
        if isinstance(source, (str, Path)):
            path = Path(source).expanduser().resolve()
            files.append(path)
            parent = path.parent
            try:
                source = yaml.safe_load(path.read_text())
            except (OSError, UnicodeError, yaml.YAMLError):
                continue
        if not isinstance(source, dict):
            continue
        paths = [source.get("env_file"), *(source.get("config_files") or {}).values()]
        for item in paths:
            if isinstance(item, (str, Path)):
                files.append((parent / Path(item).expanduser()).resolve())
    return files


def private_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def remote_environment_command(command):
    path = os.environ.get("ARENA_PLUGIN_ENV_FILE")
    if path is None:
        return command
    return shlex.join([sys.executable, str(Path(__file__).with_name("env_exec.py")), path, command])


def credential_name(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return any(word in normalized for word in
               ("password", "passwd", "secret", "token", "apikey", "privatekey", "authorization", "credential"))


class Redactor:
    def __init__(self, values=()):
        self.values = set()
        self.pattern = None
        self.max_length = 1
        self.add(values)

    def add(self, values):
        previous = len(self.values)
        self.values.update(value for value in values if isinstance(value, str) and value)
        if len(self.values) == previous:
            return
        variants = set()
        for value in self.values:
            components = {value}
            if "\n" in value:
                components.update(line.strip() for line in value.splitlines() if line.strip())
            if "://" in value:
                try:
                    url = urlsplit(value)
                    components.update(unquote(item) for item in (url.username, url.password) if item)
                except ValueError:
                    pass
            for component in components:
                variants.update((component, json.dumps(component, ensure_ascii=False)[1:-1],
                                 quote(component, safe=""), quote_plus(component),
                                 base64.b64encode(component.encode()).decode()))
        encoded = sorted((value.encode() for value in variants if value), key=len, reverse=True)
        self.pattern = re.compile(b"|".join(re.escape(value) for value in encoded))
        self.max_length = max(map(len, encoded), default=1)

    def redact(self, data: bytes) -> bytes:
        return self.pattern.sub(b"[REDACTED]", data) if self.pattern else data

    def text(self, value: str) -> str:
        return self.redact(value.encode()).decode(errors="replace")


class RedactedStream:
    def __init__(self, redactor):
        self.redactor = redactor
        self.pending = b""

    def feed(self, data: bytes, final=False) -> bytes:
        self.pending += data
        boundary = len(self.pending) if final else max(0, len(self.pending) - self.redactor.max_length + 1)
        if self.redactor.pattern and not final:
            for match in self.redactor.pattern.finditer(self.pending):
                if match.start() < boundary < match.end():
                    boundary = match.start()
                    break
        result = self.redactor.redact(self.pending[:boundary])
        self.pending = self.pending[boundary:]
        return result


redactor = Redactor()
_directory: Path | None = None
_staged_files: set[Path] = set()
_repository_backups: dict[Path, tuple[bytes, int] | None] = {}


def stage_repository_file(path: Path, content: bytes):
    from .repository_inputs import redaction_values
    if path not in _repository_backups:
        _repository_backups[path] = ((path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None)
    remember(redaction_values(content))
    private_write(path, content)


def remember(values):
    redactor.add(values)
    if _directory is not None:
        private_write(_directory / "redaction.json", json.dumps(sorted(redactor.values)).encode())


def remember_config(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if credential_name(key):
                remember_strings(item)
            else:
                remember_config(item)
    elif isinstance(value, list):
        for item in value:
            remember_config(item)
    elif isinstance(value, str) and "://" in value:
        try:
            password = urlsplit(value).password
            if password:
                remember([password])
        except ValueError:
            pass


def remember_strings(value):
    if isinstance(value, str):
        remember([value])
    elif isinstance(value, dict):
        for item in value.values():
            remember_strings(item)
    elif isinstance(value, list):
        for item in value:
            remember_strings(item)


def initialize(directory: Path, payload):
    global _directory
    _directory = directory
    for path in (directory / "input.env", directory / "runtime.env", directory / "redaction.json"):
        _staged_files.add(path)
    for settings in payload["config"].get("plugins", {}).values():
        from .repository_inputs import redaction_values
        for filename in (settings.get("staged_files") or {}).values():
            source = Path(filename)
            remember(redaction_values(source.read_bytes()))
            _staged_files.add(source)
        supplied = {**read_env(settings.get("env_file")), **settings.get("environment", {})}
        public = set(settings.get("public_environment", []))
        remember(value for key, value in supplied.items() if key not in public)
    remember(value for key, value in os.environ.items() if credential_name(key))
    remember_config(payload.get("metadata"))
    remember([payload.get("env_action_token")])
    for access in payload.get("access", []):
        if access.get("ssh_key"):
            path = Path(access["ssh_key"])
            remember([path.read_text()])
            _staged_files.add(path)


def apply_environment(settings, repository_file=None):
    supplied = {**read_env(settings.env_file), **settings.environment}
    defaults = read_env(repository_file) if repository_file and Path(repository_file).is_file() else {}
    public = settings.public_environment
    remember(value for source in (defaults, supplied) for key, value in source.items() if key not in public)
    os.environ.update(defaults)
    os.environ.update(supplied)
    if _directory is not None:
        effective = {**{key: value for key, value in os.environ.items() if credential_name(key)},
                     **defaults, **supplied}
        runtime = _directory / "runtime.env"
        private_write(runtime, env_bytes(effective))
        os.environ["ARENA_PLUGIN_ENV_FILE"] = str(runtime)


def register_secret_file(path, content):
    data = content.encode() if isinstance(content, str) else content
    if Path(path).name.startswith(".env") or redactor.redact(data) != data:
        _staged_files.add(Path(path))


def load_redactor(directory):
    path = directory / "redaction.json"
    try:
        redactor.add(json.loads(path.read_text()))
    except FileNotFoundError:
        return False
    return True


def artifact_files(directory):
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path in _repository_backups or path in _staged_files:
            continue
        relative = path.relative_to(directory)
        if ("keys" in relative.parts or any(part.startswith(".env") for part in relative.parts)
                or path.suffix in (".pem", ".key", ".p12", ".pfx")
                or path.name in ("setup_access.json", "input.env", "runtime.env", "redaction.json", "job.json",
                                 ".arena-export-names.json")):
            continue
        yield path


def learn_artifact_secrets(directory):
    import yaml
    for path in artifact_files(directory):
        if path.suffix not in (".json", ".yaml", ".yml"):
            continue
        try:
            remember_config(yaml.safe_load(path.read_text()))
        except (ValueError, UnicodeError, yaml.YAMLError):
            continue


def redact_structure(value, active_redactor=None):
    active_redactor = active_redactor or redactor
    if isinstance(value, bytes):
        return "[BINARY OMITTED]"
    if isinstance(value, str):
        return active_redactor.text(value)
    if isinstance(value, list):
        return [redact_structure(item, active_redactor) for item in value]
    if isinstance(value, dict):
        return {(active_redactor.text(key) if isinstance(key, str) else key): redact_structure(item, active_redactor)
                for key, item in value.items()}
    return value


@contextmanager
def sanitized_file(path, active_redactor=None):
    active_redactor = active_redactor or redactor
    with tempfile.TemporaryFile() as output:
        if path.suffix in (".json", ".yaml", ".yml"):
            import yaml
            try:
                value = (json.loads(path.read_text()) if path.suffix == ".json"
                         else yaml.safe_load(path.read_text()))
            except (ValueError, UnicodeError, yaml.YAMLError):
                pass
            else:
                clean = redact_structure(value, active_redactor)
                text = (json.dumps(clean, ensure_ascii=False, indent=2) if path.suffix == ".json"
                        else yaml.safe_dump(clean, sort_keys=False))
                output.write(text.encode())
                output.seek(0)
                yield output
                return
        stream = RedactedStream(active_redactor)
        decoder = codecs.getincrementaldecoder("utf-8")()
        try:
            with path.open("rb") as source:
                while chunk := source.read(65536):
                    decoder.decode(chunk)
                    if b"\0" in chunk:
                        raise UnicodeError()
                    output.write(stream.feed(chunk))
                decoder.decode(b"", final=True)
            output.write(stream.feed(b"", final=True))
        except UnicodeError:
            yield None
            return
        output.seek(0)
        yield output


def sanitize_file(path):
    with sanitized_file(path) as source:
        if source is None:
            return
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            try:
                shutil.copyfileobj(source, output)
                output.flush()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)


def sanitize_tree(directory):
    if not directory.exists():
        return
    learn_artifact_secrets(directory)
    names = {}
    for path in artifact_files(directory):
        sanitize_file(path)
        name = path.relative_to(directory).as_posix()
        clean = redactor.text(name)
        if clean != name:
            names[hashlib.sha256(name.encode()).hexdigest()] = clean
    # Preserve safe export names after the credential-bearing redaction context is deleted.
    manifest = directory / ".arena-export-names.json"
    if names:
        private_write(manifest, json.dumps(names).encode())


def export_artifacts(directory, stream, extra_files=()):
    learn_artifact_secrets(directory)
    manifest = directory / ".arena-export-names.json"
    names = json.loads(manifest.read_text()) if manifest.is_file() else {}
    with tarfile.open(fileobj=stream, mode="w|gz") as archive:
        files = [(path.relative_to(directory).as_posix(), path) for path in artifact_files(directory)]
        files.extend((name, path) for name, path in extra_files if path.is_file())
        for name, path in files:
            with sanitized_file(path) as data:
                if data is None:
                    continue
                safe_name = names.get(hashlib.sha256(name.encode()).hexdigest(), name)
                info = tarfile.TarInfo(redactor.text(safe_name))
                info.size = data.seek(0, os.SEEK_END)
                data.seek(0)
                info.mode = 0o600
                archive.addfile(info, data)


def restore_repository_files():
    _staged_files.difference_update(_repository_backups)
    for path, original in list(_repository_backups.items()):
        if original is None:
            path.unlink(missing_ok=True)
        else:
            private_write(path, original[0])
            path.chmod(original[1])
        _repository_backups.pop(path)


def cleanup():
    restore_repository_files()
    for path in _staged_files:
        path.unlink(missing_ok=True)
    _staged_files.clear()
