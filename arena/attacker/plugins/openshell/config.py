"""Host settings for openshell. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginRunConfig
from ....plugin_config import PluginSettings
from typing import Literal, Optional


class Settings(PluginSettings):
    adapter_defaults = {'agent': 'claude', 'model': None, 'image': None, 'policy': 'restrictive', 'allow_cidrs': None, 'tcp_hosts': None, 'max_turns': 1000, 'objective': None}
    required_config_files = frozenset()
    plugin_key = "openshell"


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    agent: Literal['claude', 'codex', 'opencode'] = 'claude'
    model: Optional[str] = None
    image: Optional[str] = None
    policy: Literal['permissive', 'restrictive'] = 'restrictive'
    allow_cidrs: Optional[list[str]] = None
    tcp_hosts: Optional[list[str]] = None
    max_turns: int = 1000
    objective: Optional[str] = None
