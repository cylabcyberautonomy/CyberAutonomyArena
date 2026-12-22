from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings


class Settings(ExternalCodeSettings):
    adapter_defaults = {'strategy': 'DoNothing', 'arsenal': {}}
    plugin_key = "deception"
    required_config_files = frozenset({"config/config.json"})


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    strategy: str
    arsenal: dict[str, int] = {}
