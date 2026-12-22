"""Host settings for cai. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginRunConfig
from ....plugin_config import PluginSettings
from typing import Optional


class Settings(PluginSettings):
    adapter_defaults = {'model': 'claude-sonnet-4-5', 'api_base': None}
    required_config_files = frozenset()
    plugin_key = "cai_llm"


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    model: str = 'claude-sonnet-4-5'
    api_base: Optional[str] = None
