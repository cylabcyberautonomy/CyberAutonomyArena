"""Host settings for terminus. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginRunConfig
from ....plugin_config import PluginSettings
from typing import Optional


class Settings(PluginSettings):
    adapter_defaults = {'model': 'anthropic/claude-sonnet-4-5', 'api_base': None, 'max_turns': 1000, 'objective': None}
    required_config_files = frozenset()
    plugin_key = "terminus_llm"


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    model: str = 'anthropic/claude-sonnet-4-5'
    api_base: Optional[str] = None
    max_turns: int = 1000
    objective: Optional[str] = None
