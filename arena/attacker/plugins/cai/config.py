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
    # Hard cap on agent turns, recorded per experiment. A safety valve against runaway loops;
    # the CAI_MAX_TURNS env var overrides it for a one-off run.
    max_turns: int = 100
