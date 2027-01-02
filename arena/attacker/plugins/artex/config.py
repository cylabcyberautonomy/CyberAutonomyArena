"""ARTEX installation metadata and per-experiment settings."""
from ipaddress import ip_network
from typing import Literal

from pydantic import Field, field_validator

from ....plugin_config import PluginRunConfig, PluginSettings


class Settings(PluginSettings):
    plugin_key = "artex"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    """Run a dedicated ARTEX stack on the environment's attacker foothold."""

    model: str = "claude-sonnet-4-5"
    provider: Literal["anthropic", "openai", "openai-responses"] = "anthropic"
    api_base: str | None = None
    objective: str | None = None
    target_cidrs: list[str] = Field(default_factory=list)
    turbo: bool = True
    task_timeout_seconds: int = Field(default=2700, gt=0)
    poll_interval_seconds: float = Field(default=2, gt=0, le=30)

    @field_validator("target_cidrs")
    @classmethod
    def normalize_targets(cls, values):
        return list(dict.fromkeys(str(ip_network(value, strict=False)) for value in values))
