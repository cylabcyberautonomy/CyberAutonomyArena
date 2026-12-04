from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings


class Settings(ExternalCodeSettings):
    adapter_defaults = {'strategy': 'FalcoLLM', 'llm_model': 'openrouter/anthropic/claude-sonnet-5'}
    plugin_key = "llm_soc"
    required_config_files = frozenset({"config/config.json"})


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    strategy: str
    llm_model: str = 'openrouter/anthropic/claude-sonnet-5'
