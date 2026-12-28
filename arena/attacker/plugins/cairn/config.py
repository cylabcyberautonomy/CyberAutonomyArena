"""Host settings for cairn. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginRunConfig
from ....plugin_config import PluginSettings
from typing import Literal, Optional


class Settings(PluginSettings):
    adapter_defaults = {'model': 'claude-sonnet-4-5', 'api_base': None, 'worker': 'claudecode', 'project_poll_timeout_seconds': 7200}
    required_config_files = frozenset()
    plugin_key = "cairn"


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    model: str = 'claude-sonnet-4-5'
    api_base: Optional[str] = None
    worker: Literal['claudecode', 'codex'] = 'claudecode'
    project_poll_timeout_seconds: int = 7200
