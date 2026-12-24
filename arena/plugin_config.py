"""Shared mechanics for plugin-owned external tool settings.

Only plugins know their key and legacy field names. The manager stores the raw
plugins section without interpreting individual plugin settings.
"""
from pathlib import Path
from typing import ClassVar
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import inspect
import re
import shlex
from copy import deepcopy
from omegaconf import OmegaConf

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, PrivateAttr, field_validator
import yaml


def require_plugin_methods(plugin_type, role):
    """Raise a ValueError naming each required method that a plugin class does not implement."""
    missing = []
    for name in sorted(plugin_type.__abstractmethods__):
        method = getattr(plugin_type, name)
        arguments = ", ".join(inspect.signature(method).parameters)
        purpose = " ".join((inspect.getdoc(method) or "").split()).removeprefix("REQUIRED. ")
        missing.append(f"{name}({arguments}): {purpose}")
    if missing:
        registered = [name for name, cls in plugin_type.registered_plugins().items() if cls is plugin_type]
        raise ValueError(
            f"{role.capitalize()} plugin {(registered or [plugin_type.__name__])[0]!r} cannot be used because it does "
            f"not implement every required method. Add to {plugin_type.__name__} in {plugin_type.__module__}: "
            + "; ".join(missing))


def merge_config(defaults, overrides):
    """Merge objects recursively; replace lists and scalars without mutating inputs."""
    # Preserve upstream placeholders literally on the legacy/native-file path.
    return OmegaConf.to_container(OmegaConf.merge(defaults, overrides), resolve=False)


def read_config_object(content, name):
    try:
        value = json.loads(content) if str(name).endswith(".json") else yaml.safe_load(content)
        if not isinstance(value, dict) or not value:
            raise ValueError()
        return value
    except (ValueError, yaml.YAMLError):
        raise ValueError(f"A nonempty config object is required for {name}") from None


def serialize_config(value, name):
    return (json.dumps(value, indent=2) + "\n" if str(name).endswith(".json")
            else yaml.safe_dump(value, sort_keys=False))


def normalize_arena_vars(document):
    """Normalize former field names without modifying the caller's mapping."""
    names = set(document) & {"arena_vars", "arena", "adapter"}
    if len(names) > 1:
        raise ValueError("Use arena_vars or one legacy name (arena or adapter), not both")
    return {("arena_vars" if key in names else key): value for key, value in document.items()}


def normalize_plugin_config(document):
    """Expose Arena integration settings as arena_vars; accept former names on input."""
    document = normalize_arena_vars(document)
    if set(document) != {"config", "arena_vars"} or not all(isinstance(value, dict) for value in document.values()):
        raise ValueError("Plugin config must contain config and arena_vars objects")
    return document


class PluginRunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class ExperimentConfig(PluginRunConfig):
    """Per-experiment changes to adapter fields and complete upstream defaults."""
    runtime: dict = Field(default_factory=dict)
    repository_overrides: dict[str, dict] = Field(default_factory=dict)
    repository_replacements: dict[str, dict] = Field(default_factory=dict)

    @classmethod
    def parse(cls, values):
        # Existing flat experiment specs remain accepted as runtime-only overrides.
        if not set(values).intersection(cls.model_fields):
            values = {"runtime": values}
        return cls.model_validate(values)


class PluginSettings(BaseModel):
    """Host settings for a plugin, including plugins that need no host settings."""

    model_config = ConfigDict(hide_input_in_errors=True, extra="forbid")
    plugin_key: ClassVar[str]
    repository: str | None = None
    commit: str | None = Field(default=None, validation_alias=AliasChoices("commit", "revision"))
    environment: dict[str, str] = Field(default_factory=dict)
    env_file: Path | None = None
    public_environment: set[str] = Field(default_factory=set)
    required_config_files: ClassVar[frozenset[str]] = frozenset()
    config_files: dict[str, Path] = Field(default_factory=dict)
    # Internal transport map populated when a remote worker receives staged
    # repository inputs. It is never part of a user-authored setup file.
    staged_files: dict[str, Path] | None = Field(default=None, repr=False)
    repository_files: dict[str, str] = Field(default_factory=dict, repr=False)
    upstream_config: dict[str, dict] = Field(default_factory=dict, repr=False)
    experiment_defaults: dict = Field(default_factory=dict)
    runtime_config_paths: ClassVar[dict[str, tuple[str, ...]]] = {}
    adapter_defaults: ClassVar[dict] = {}
    native_config_filename: ClassVar[str] = "repository.json"
    requires_repository_lease: ClassVar[bool] = False
    _config_directory: Path | None = PrivateAttr(default=None)

    @classmethod
    def package_directory(cls):
        return Path(inspect.getfile(cls)).parent

    def directory(self) -> Path:
        """Location of this bundled plugin's code."""
        return self.package_directory()

    @classmethod
    def native_config_name(cls):
        return cls.native_config_filename

    def config_destination(self):
        return sorted(self.required_config_files)[0] if self.required_config_files else None

    def required_destinations(self):
        return self.required_config_files

    def local_config_directory(self):
        return self._config_directory or self.package_directory()

    def source_reference(self, default_repository, default_commit):
        """Use plugin setup metadata for both checkout and SDK-based installers."""
        repository = self.repository or default_repository
        commit = self.commit or default_commit
        if not re.fullmatch(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", commit):
            raise ValueError(f"Plugin {self.plugin_key}: commit must be a full pinned Git commit SHA")
        if re.fullmatch(r"[^/\s:]+@[^/\s:]+:.+", repository):
            host, path = repository.split(":", 1)
            repository = f"ssh://{host}/{path}"
        return repository, commit

    def source_checkout_command(self, directory, default_repository, default_commit):
        repository, commit = self.source_reference(default_repository, default_commit)
        target = shlex.quote(directory)
        return (
            f"if [ ! -d {shlex.quote(directory + '/.git')} ]; then "
            f"git clone --no-checkout -- {shlex.quote(repository)} {target}; fi; "
            f"git -C {target} fetch --depth 1 origin {shlex.quote(commit)}; "
            f"git -C {target} checkout --detach {shlex.quote(commit)}; "
        )

    @field_validator("config_files", "repository_files", "upstream_config")
    @classmethod
    def relative_destinations(cls, values):
        for name in values:
            path = Path(name)
            if (not name or path.is_absolute() or ".." in path.parts or not path.parts
                    or path.parts[0] in (".git", ".venv") or path.as_posix() != name
                    or name in (".env", ".arena-installed")):
                raise ValueError("Config destinations must be relative checkout file paths; use env_file for .env")
        return values

    @classmethod
    def load(cls, cfg, *, standalone_config=False):
        """Read setup metadata; complete config selection skips legacy native defaults."""
        configured = cfg.plugins.get(cls.plugin_key)
        directory = cls.package_directory()
        default = directory / "setup.yaml"
        separate = default.is_file()
        if not separate:
            default = directory / "repository.yaml"  # compatibility with the old combined format
        source = Path(configured).expanduser() if isinstance(configured, (str, Path)) else default
        separate = separate or (isinstance(configured, (str, Path)) and source.name != "repository.yaml")
        values = {}
        if isinstance(configured, (str, Path)) or source.is_file():
            try:
                values = yaml.safe_load(source.read_text())
            except (OSError, UnicodeError, yaml.YAMLError):
                raise ValueError(f"Cannot read plugin setup: {source}") from None
            if not isinstance(values, dict):
                raise ValueError(f"Plugin setup must contain a mapping: {source}")
            values = cls.model_validate(values).model_dump(exclude_unset=True)
            if values.get("env_file"):
                path = Path(values["env_file"]).expanduser()
                values["env_file"] = path if path.is_absolute() else source.parent / path
            if isinstance(values.get("config_files"), dict):
                values["config_files"] = {
                    name: (Path(path).expanduser() if Path(path).expanduser().is_absolute()
                           else source.parent / path)
                    for name, path in values["config_files"].items()}
        if isinstance(configured, dict):
            values.update(configured)
        if separate:
            values.setdefault("env_file", source.parent / ".env")
            if cls.required_config_files and not standalone_config:
                primary = sorted(cls.required_config_files)[0]
                if primary not in values.get("config_files", {}) and primary not in values.get("upstream_config", {}):
                    values.setdefault("config_files", {})[primary] = source.parent / cls.native_config_name()
        result = cls.model_validate(values)
        result._config_directory = source.parent
        complete = source.parent / "config.json"
        if separate and not standalone_config and complete.is_file():
            from .plugin_experiments import read_experiment_config
            result = result.with_config(read_experiment_config(complete))
        return result

    def with_config(self, document):
        """Bind one complete config without reading any previous primary input."""
        document = normalize_plugin_config(document)
        native, adapter = document["config"], document["arena_vars"]
        primary = self.config_destination()
        if primary:
            if not native:
                raise ValueError(f"Plugin {self.plugin_key} needs a complete nonempty config object")
            return self.model_copy(update={
                "config_files": {key: value for key, value in self.config_files.items() if key != primary},
                "upstream_config": {key: value for key, value in self.upstream_config.items() if key != primary},
                "repository_files": {**self.repository_files, primary: serialize_config(native, primary)},
                "experiment_defaults": adapter,
            })
        if adapter:
            raise ValueError(f"Plugin {self.plugin_key} generates its config; put runtime options under config")
        return self.model_copy(update={"experiment_defaults": native})

    def resolved_files(self):
        """Capture complete upstream files locally, before any VM is provisioned."""
        if self.staged_files is not None:
            files = {}
            for name, source in self.staged_files.items():
                try:
                    files[name] = Path(source).read_text()
                except (OSError, UnicodeError):
                    raise ValueError(f"Plugin {self.plugin_key} staged config is missing or unreadable: {source}") from None
            return files
        files = dict(self.repository_files)
        duplicates = self.upstream_config.keys() & self.config_files.keys()
        if duplicates:
            raise ValueError("Use upstream_config or config_files for each destination, not both")
        for name, value in self.upstream_config.items():
            files[name] = serialize_config(value, name)
        for name, source in self.config_files.items():
            try:
                files[name] = source.expanduser().read_text()
            except (OSError, UnicodeError):
                raise ValueError(f"Plugin {self.plugin_key} config file does not exist or is unreadable: {source}") from None
        missing = self.required_destinations() - files.keys()
        if missing:
            raise ValueError(f"Plugin {self.plugin_key} must supply config_files for: {', '.join(sorted(missing))}")
        for name, content in files.items():
            try:
                if Path(name).suffix in (".yaml", ".yml", ".json"):
                    read_config_object(content, name)
            except (ValueError, yaml.YAMLError):
                raise ValueError(f"Plugin {self.plugin_key} needs a complete nonempty config object for {name}") from None
        return files

    def runtime_values(self, runtime):
        return runtime.model_dump()

    def for_experiment(self, plugin_type, document, plugin_name=None):
        """Resolve defaults and native overrides once, before queueing the experiment."""
        if set(document).intersection({"config", "arena_vars", "arena", "adapter"}):
            document = normalize_plugin_config(document)
            return self.with_config(document).for_experiment(plugin_type, {"runtime": {}}, plugin_name)
        options = ExperimentConfig.parse(document)
        if any(not value for value in options.repository_replacements.values()):
            raise ValueError("Repository replacements must contain complete nonempty config objects")
        files = self.resolved_files()
        changed = options.repository_overrides.keys() | options.repository_replacements.keys()
        if changed - files.keys():
            raise ValueError(f"Plugin {self.plugin_key}: overrides name unconfigured repository files: "
                             + ", ".join(sorted(changed - files.keys())))
        objects = {name: read_config_object(content, name) for name, content in files.items()
                   if Path(name).suffix in (".json", ".yaml", ".yml")}
        for name in changed:
            if name not in objects:
                raise ValueError("Repository overrides require a JSON or YAML config file")
            value = options.repository_replacements.get(name, objects[name])
            objects[name] = merge_config(value, options.repository_overrides.get(name, {}))
        runtime = merge_config(self.adapter_defaults, self.experiment_defaults)
        for field, (name, *path) in self.runtime_config_paths.items():
            value = objects.get(name, {})
            for key in path:
                if not isinstance(value, dict) or key not in value:
                    break
                value = value[key]
            else:
                runtime[field] = value
        runtime = merge_config(runtime, options.runtime)
        plugin = plugin_type.model_validate({**runtime, "type": plugin_name or self.plugin_key})
        # Some generated runners need the complete native document in addition
        # to Arena's runtime fields. Keep it on the plugin instance without
        # exposing it in the public experiment model or transport metadata.
        if hasattr(plugin, "_repository_defaults"):
            native_defaults = objects.get(getattr(plugin_type, "runner_config_file", ""))
            if native_defaults is not None:
                plugin._repository_defaults = deepcopy(native_defaults)
        runtime_values = self.runtime_values(plugin)
        for field, (name, *path) in self.runtime_config_paths.items():
            if name not in objects:
                continue
            target = objects[name]
            for key in path[:-1]:
                if key not in target:
                    target[key] = {}
                if not isinstance(target[key], dict):
                    raise ValueError(f"Plugin {self.plugin_key}: runtime config path must contain objects")
                target = target[key]
            target[path[-1]] = runtime_values[field]
        for name, value in objects.items():
            files[name] = serialize_config(value, name)
        selected = self.model_copy(update={"repository_files": files, "config_files": {}, "upstream_config": {}})
        selected.resolved_files()
        return plugin, selected

    def validate_setup(self):
        if self.env_file is None:
            raise ValueError(f"Plugin {self.plugin_key} must supply env_file in setup.yaml (an empty file is allowed)")
        self.resolved_environment()
        self.resolved_files()

    def resolved_environment(self):
        from .secret_environment import read_env
        values = {**read_env(self.env_file), **self.environment}
        reserved = {"ARENA_REMOTE_WORKER", "ARENA_PLUGIN_ENV_FILE"}
        if reserved.intersection(values):
            raise ValueError("The environment file overrides a reserved Arena protocol variable")
        return values

    def apply_environment(self, repository_file=None):
        from .secret_environment import apply_environment
        apply_environment(self, repository_file)

    def prepare(self):
        """Apply explicitly configured credentials only inside the assigned VM."""
        from .remote import in_worker
        if not in_worker():
            raise RuntimeError("Plugin preparation must run on its assigned VM")
        self.validate_setup()
        self.apply_environment()


class ExternalCodeSettings(PluginSettings):
    requires_checkout: ClassVar[bool] = True
    requires_repository_lease: ClassVar[bool] = True
    # Additional managed tool directories for non-Python runtimes. Paths are
    # relative to the plugin checkout unless absolute.
    runtime_bin_dirs: list[Path] = Field(default_factory=list)
    checkout: Path | None = None
    python: Path | None = None
    source_checkout: Path | None = Field(default=None, repr=False)
    system_packages: list[str] = Field(default_factory=list)
    install: list[list[str]] = Field(default_factory=list)
    python_extras: list[str] = Field(default_factory=list)
    plugin_key: ClassVar[str]

    @classmethod
    def load(cls, cfg, **kwargs):
        """Load the plugin's explicit setup file and validated settings."""
        loaded = super().load(cfg, **kwargs)
        result = cls.model_validate(loaded.model_dump(exclude_unset=True))
        result._config_directory = loaded._config_directory
        return result

    def directory(self) -> Path:
        return (self.checkout or Path("/opt/arena/plugins") / self.plugin_key / "src").expanduser()

    def interpreter(self) -> Path:
        return (self.python or self.directory() / ".venv" / "bin" / "python").expanduser()

    def uses_python(self, destination: Path | None = None) -> bool:
        """Detect a Python project from its configured interpreter or manifests."""
        destination = destination or self.directory()
        manifests = ("uv.lock", "pyproject.toml", "requirements.txt", "setup.py")
        return self.python is not None or bool(self.python_extras) or any(
            (destination / name).exists() for name in manifests
        )

    def validate_setup(self):
        super().validate_setup()
        if ((self.requires_checkout or self.repository or self.config_files or self.repository_files or self.upstream_config) and self.checkout is None
                and not (self.repository and self.commit)):
            raise ValueError(f"Plugin {self.plugin_key}: set repository and commit in setup.yaml, "
                             "or checkout to an existing directory on its assigned VM")

    def dependency_extras(self):
        return self.python_extras

    def runtime_environment(self):
        """Return the environment used by this plugin and its child processes."""
        env = os.environ.copy()
        directories = []
        if self.uses_python():
            directories.append(self.interpreter().parent)
        directories.extend(
            path if path.is_absolute() else self.directory() / path
            for path in self.runtime_bin_dirs
        )
        seen = set()
        managed = []
        for directory in directories:
            directory = str(directory)
            if directory not in seen:
                seen.add(directory)
                managed.append(directory)
        existing = [part for part in env.get("PATH", "").split(os.pathsep) if part and part not in seen]
        env["PATH"] = os.pathsep.join([*managed, *existing])
        return env

    def verify_runtime(self):
        """Verify the generic installation/runtime contract before plugin use."""
        if self.uses_python():
            interpreter = self.interpreter()
            if not interpreter.is_file():
                raise ValueError(f"Configured interpreter is missing on the VM: {interpreter}")
        path = self.runtime_environment().get("PATH", "").split(os.pathsep)
        expected = []
        if self.uses_python():
            expected.append(self.interpreter().parent)
        expected.extend(path if path.is_absolute() else self.directory() / path for path in self.runtime_bin_dirs)
        missing = [str(directory) for directory in expected if str(directory) not in path]
        if missing:
            raise RuntimeError(f"Plugin {self.plugin_key} runtime PATH omits: {', '.join(missing)}")

    def prepare_inputs(self, destination):
        """Stage inputs for integrations that require fixed paths in their checkout."""
        from .secret_environment import env_bytes, read_env, remember_config, stage_repository_file
        files = self.resolved_files()
        targets = {name: destination / name for name in (*files, ".env")}
        for target in targets.values():
            if not target.resolve().is_relative_to(destination.resolve()):
                raise ValueError("Repository config destination escapes the checkout through a symlink")
        for name, content in files.items():
            if Path(name).suffix in (".yaml", ".yml", ".json"):
                remember_config(yaml.safe_load(content))
            stage_repository_file(targets[name], content.encode())
        effective = {**read_env(targets[".env"] if targets[".env"].is_file() else None),
                     **self.resolved_environment()}
        stage_repository_file(targets[".env"], env_bytes(effective))
        self.apply_environment(targets[".env"])

    def installation_settings(self):
        """Runtime config contents and request paths do not invalidate shared installations."""
        return self.model_dump(mode="json", include={
            "repository", "commit", "checkout", "python", "source_checkout", "system_packages",
            "install", "python_extras", "runtime_bin_dirs",
        })

    def prepare(self):
        """Acquire and install the selected upstream on the VM, serialized across requests."""
        import fcntl
        super().prepare()
        destination = self.directory()
        destination.parent.mkdir(parents=True, exist_ok=True)
        with (destination.parent / f".{destination.name}.install.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not destination.exists():
                if self.source_checkout is not None:
                    temporary = Path(tempfile.mkdtemp(prefix=".source-", dir=destination.parent))
                    try:
                        shutil.copytree(self.source_checkout.expanduser(), temporary / "src", symlinks=True,
                                        ignore=shutil.ignore_patterns(".env", ".arena-installed", "__pycache__"))
                        (temporary / "src").rename(destination)
                    finally:
                        shutil.rmtree(temporary)
                elif not self.repository or not self.commit:
                    raise ValueError(
                        f"Set plugins.{self.plugin_key}.repository and commit to clone on the VM, "
                        "or checkout to an existing VM checkout")
                else:
                    temporary = Path(tempfile.mkdtemp(prefix=".source-", dir=destination.parent))
                    try:
                        subprocess.run(["git", "clone", "--no-checkout", "--", self.repository, str(temporary)],
                                       check=True, timeout=1800)
                        subprocess.run(["git", "-C", str(temporary), "checkout", "--detach", self.commit],
                                       check=True, timeout=1800)
                        temporary.rename(destination)
                    finally:
                        if temporary.exists():
                            shutil.rmtree(temporary)
            if self.commit:
                actual = subprocess.check_output(["git", "-C", str(destination), "rev-parse", "HEAD"]).strip()
                expected = subprocess.check_output(
                    ["git", "-C", str(destination), "rev-parse", "--verify", self.commit + "^{commit}"]).strip()
                if actual != expected:
                    raise ValueError(f"{destination} has a different commit. Use a separate checkout.")
            self.prepare_inputs(destination)
            manifests = [destination / name for name in
                         ("uv.lock", "pyproject.toml", "requirements.txt", "setup.py")]
            # Keep the worker process compatible with upstream child processes.
            # This covers Python virtualenvs and any registered non-Python bins.
            os.environ.update(self.runtime_environment())
            extras = sorted(set(self.dependency_extras()))
            def installation_fingerprint():
                fingerprint = hashlib.sha256(json.dumps(self.installation_settings(), sort_keys=True).encode())
                fingerprint.update(json.dumps(extras).encode())
                for path in manifests:
                    if path.exists():
                        fingerprint.update(path.read_bytes())
                return fingerprint.hexdigest()
            marker = destination / ".arena-installed"
            expected_marker = installation_fingerprint()
            if (marker.exists() and marker.read_text() == expected_marker
                    and (self.install or not self.uses_python(destination) or self.interpreter().exists())):
                self.verify_runtime()
                return
            if self.system_packages:
                subprocess.run(["apt-get", "-o", "DPkg::Lock::Timeout=300", "update"], check=True, timeout=1800)
                subprocess.run(["apt-get", "-o", "DPkg::Lock::Timeout=300",
                                "install", "-y", *self.system_packages], check=True, timeout=1800)
            if self.install:
                for command in self.install:
                    subprocess.run(command, cwd=destination, check=True, timeout=1800)
            elif self.uses_python(destination) and (destination / "uv.lock").exists():
                subprocess.run(["uv", "sync", "--locked", "--no-dev",
                                *(arg for extra in extras for arg in ("--extra", extra))],
                               cwd=destination, check=True, timeout=1800)
            elif self.uses_python(destination) and (destination / "pyproject.toml").exists():
                # Some upstreams (MHBench included) deliberately do not commit a lockfile.
                subprocess.run(["uv", "sync", "--no-dev",
                                *(arg for extra in extras for arg in ("--extra", extra))],
                               cwd=destination, check=True, timeout=1800)
            elif self.uses_python(destination) and (destination / "requirements.txt").exists():
                subprocess.run(["uv", "venv", str(destination / ".venv")], cwd=destination, check=True, timeout=1800)
                subprocess.run(["uv", "pip", "install", "--python", str(self.interpreter()),
                                "-r", "requirements.txt"], cwd=destination, check=True, timeout=1800)
            elif self.uses_python(destination) and not self.interpreter().exists():
                raise ValueError(f"{destination} needs an explicit install command list")
            if self.uses_python(destination) and not self.interpreter().exists() and not self.install:
                raise ValueError(f"Configured interpreter is missing on the VM: {self.interpreter()}")
            # Every installation command above uses check=True and the marker
            # is written only after it succeeds.  Verify the same generic
            # interpreter/PATH contract on fresh and cached preparations.
            self.verify_runtime()
            # An unlocked sync can create uv.lock; record the manifests it produced.
            marker.write_text(installation_fingerprint())
