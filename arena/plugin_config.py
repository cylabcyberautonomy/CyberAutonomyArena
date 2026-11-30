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

from pydantic import BaseModel, ConfigDict, Field, model_validator


class PluginSettings(BaseModel):
    """Host settings for a plugin, including plugins that need no host settings."""

    model_config = ConfigDict(hide_input_in_errors=True)
    plugin_key: ClassVar[str]
    environment: dict[str, str] = Field(default_factory=dict)
    env_file: Path | None = None
    config_file: Path | None = None
    config_destination: str = "config/config.json"
    config_files: dict[str, Path] = Field(default_factory=dict)
    config_directory: Path | None = None
    staged_files: dict[str, Path] | None = Field(default=None, exclude=True, repr=False)
    public_environment: set[str] = Field(default_factory=set)

    @model_validator(mode="after")
    def valid_config_destinations(self):
        from .repository_inputs import destination_path
        destination_path(self.config_destination)
        for name in self.config_files:
            destination_path(name)
        return self

    def directory(self) -> Path:
        return (self.config_directory or Path("/opt/arena/plugins") / self.plugin_key / "src").expanduser()

    @classmethod
    def load(cls, cfg):
        return cls.model_validate(cfg.plugins.get(cls.plugin_key, {}))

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

    def _check_worker(self):
        from .remote import in_worker
        if not in_worker():
            raise RuntimeError("Plugin preparation must run on its assigned VM")
        self.resolved_environment()

    def prepare(self):
        """Stage selected repository files and environment only on the assigned VM."""
        from .repository_inputs import materialize
        self._check_worker()
        materialize(self, self.directory())
        self.apply_environment()


class ExternalCodeSettings(PluginSettings):
    requires_checkout: ClassVar[bool] = True
    python_required: ClassVar[bool] = True
    checkout: Path | None = None
    python: Path | None = None
    repository: str | None = None
    revision: str | None = None
    system_packages: list[str] = Field(default_factory=list)
    install: list[list[str]] = Field(default_factory=list)
    plugin_key: ClassVar[str]
    legacy_dir: ClassVar[str | None] = None
    legacy_python: ClassVar[str | None] = None

    @classmethod
    def load(cls, cfg):
        """Merge legacy flat values with explicit settings from this plugin section."""
        values = {}
        if cls.legacy_dir:
            values["checkout"] = getattr(cfg, cls.legacy_dir, None)
        if cls.legacy_python:
            values["python"] = getattr(cfg, cls.legacy_python, None)
        values.update((getattr(cfg, "plugins", None) or {}).get(cls.plugin_key, {}))
        return cls.model_validate(values)

    def directory(self) -> Path:
        return (self.checkout or super().directory()).expanduser()

    def interpreter(self) -> Path:
        return (self.python or self.directory() / ".venv" / "bin" / "python").expanduser()

    def prepare(self):
        """Acquire and install the selected upstream on the VM, serialized across requests."""
        import fcntl
        self._check_worker()
        self.apply_environment()
        destination = self.directory()
        destination.parent.mkdir(parents=True, exist_ok=True)
        with (destination.parent / f".{destination.name}.install.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not destination.exists():
                if not self.repository or not self.revision:
                    raise ValueError(
                        f"Set plugins.{self.plugin_key}.repository and revision to clone on the VM, "
                        "or checkout to an existing VM checkout")
                temporary = Path(tempfile.mkdtemp(prefix=".source-", dir=destination.parent))
                try:
                    subprocess.run(["git", "clone", "--no-checkout", "--", self.repository, str(temporary)],
                                   check=True, timeout=1800)
                    subprocess.run(["git", "-C", str(temporary), "checkout", "--detach", self.revision],
                                   check=True, timeout=1800)
                    temporary.rename(destination)
                finally:
                    if temporary.exists():
                        shutil.rmtree(temporary)
            from .repository_inputs import materialize
            materialize(self, destination)
            self.apply_environment(destination / ".env")
            if self.revision:
                actual = subprocess.check_output(["git", "-C", str(destination), "rev-parse", "HEAD"]).strip()
                expected = subprocess.check_output(
                    ["git", "-C", str(destination), "rev-parse", "--verify", self.revision + "^{commit}"]).strip()
                if actual != expected:
                    raise ValueError(f"{destination} has a different revision. Use a separate checkout.")
            manifests = [destination / name for name in
                         ("uv.lock", "pyproject.toml", "requirements.txt", "setup.py")]
            fingerprint = hashlib.sha256(json.dumps(self.model_dump(mode="json", exclude={"env_file", "environment", "public_environment"}), sort_keys=True).encode())
            for path in manifests:
                if path.exists():
                    fingerprint.update(path.read_bytes())
            marker = destination / ".arena-installed"
            expected_marker = fingerprint.hexdigest()
            if (marker.exists() and marker.read_text() == expected_marker
                    and (self.install or not self.python_required or self.interpreter().exists())):
                return
            if self.system_packages:
                subprocess.run(["apt-get", "-o", "DPkg::Lock::Timeout=300", "update"], check=True, timeout=1800)
                subprocess.run(["apt-get", "-o", "DPkg::Lock::Timeout=300",
                                "install", "-y", *self.system_packages], check=True, timeout=1800)
            if self.install:
                for command in self.install:
                    subprocess.run(command, cwd=destination, check=True, timeout=1800)
            elif self.python_required and (destination / "uv.lock").exists():
                subprocess.run(["uv", "sync", "--locked", "--no-dev"], cwd=destination, check=True, timeout=1800)
            elif self.python_required and (destination / "requirements.txt").exists():
                subprocess.run(["uv", "venv", str(destination / ".venv")], cwd=destination, check=True, timeout=1800)
                subprocess.run(["uv", "pip", "install", "--python", str(self.interpreter()),
                                "-r", "requirements.txt"], cwd=destination, check=True, timeout=1800)
            elif self.python_required and not self.interpreter().exists():
                raise ValueError(f"{destination} needs an explicit install command list")
            if self.python_required and not self.interpreter().exists() and not self.install:
                raise ValueError(f"Configured interpreter is missing on the VM: {self.interpreter()}")
            marker.write_text(expected_marker)
