"""Host settings for openshell. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginSettings
from typing import Literal, Optional
from pydantic import BaseModel


class Settings(PluginSettings):
    plugin_key = "openshell"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    agent: Literal['claude', 'codex', 'opencode'] = 'claude'
    model: Optional[str] = None
    image: Optional[str] = None
    policy: Literal['permissive', 'restrictive'] = 'restrictive'
    allow_cidrs: Optional[list[str]] = None
    tcp_hosts: Optional[list[str]] = None
    max_turns: int = 1000
    objective: Optional[str] = None
