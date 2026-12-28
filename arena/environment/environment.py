"""EnvironmentConfig — the environment section of an experiment submission."""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field, model_validator


class EnvironmentConfig(BaseModel):
    environment_plugin: str
    environment_spec: str
    environment_config: Optional[str] = None

    @model_validator(mode="after")
    def _validate(self) -> "EnvironmentConfig":
        from .plugins.base import EnvironmentPlugin
        from . import plugins  # noqa: F401

        if EnvironmentPlugin.get_plugin(self.environment_plugin) is None:
            raise ValueError(
                f"Unknown environment_plugin {self.environment_plugin!r}. "
                f"Available: {list(EnvironmentPlugin.registered_plugins())}"
            )
        return self

    @property
    def resolved_name(self) -> str:
        """The topology PATH the internal readers key off (experiment.environment_spec)."""
        return self.environment_spec


class DeployedEnvironment(BaseModel):
    """The provisioning result the environment hands back after provision()."""
    topology_spec: str
    ip: Optional[str] = None
    spec: Optional[str] = None
    project_name: Optional[str] = None


class ObjectiveVerdict(BaseModel):
    """Whether the attacker met its objective, and the collected files that show it."""
    met: bool
    evidence: list[str] = Field(min_length=1)   # paths inside the folder that judge_objective() was given


def build_environment(value):
    """Build the EnvironmentPlugin from an EnvironmentConfig, its explicit dict, or a built plugin."""
    from .plugins.base import EnvironmentPlugin
    from . import plugins  # noqa: F401

    if isinstance(value, EnvironmentPlugin):
        plugin = value
    else:
        cfg = value if isinstance(value, EnvironmentConfig) else EnvironmentConfig.model_validate(value)
        plugin_cls = EnvironmentPlugin.get_plugin(cfg.environment_plugin)
        if plugin_cls is None:
            raise ValueError(
                f"Unknown environment_plugin {cfg.environment_plugin!r}. "
                f"Available: {list(EnvironmentPlugin.registered_plugins())}"
            )
        plugin = plugin_cls(type=cfg.environment_plugin, environment_spec=cfg.environment_spec)
    from ..remote import in_worker
    if in_worker():
        return plugin
    from .remote import RemoteEnvironment
    return RemoteEnvironment(plugin)
