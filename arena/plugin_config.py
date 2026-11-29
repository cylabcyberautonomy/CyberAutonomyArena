"""Shared mechanics for plugin-owned external tool settings.

Only plugins know their key and legacy field names. The manager stores the raw
plugins section without interpreting individual plugin settings.
"""
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel


class PluginSettings(BaseModel):
    """Host settings for a plugin, including plugins that need no host settings."""

    plugin_key: ClassVar[str]

    @classmethod
    def load(cls, cfg):
        return cls.model_validate(cfg.plugins.get(cls.plugin_key, {}))


class ExternalCodeSettings(PluginSettings):
    checkout: Path | None = None
    python: Path | None = None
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
        if self.checkout is None:
            raise ValueError(f"Set plugins.{self.plugin_key}.checkout in config.yaml")
        return self.checkout

    def interpreter(self) -> Path:
        return self.python or self.directory() / ".venv" / "bin" / "python"
