from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings, PluginSettings
from typing import Optional


class Settings(ExternalCodeSettings):
    adapter_defaults = {'model': 'gpt-5', 'api_base': None, 'api_key_env': 'OPENAI_API_KEY', 'max_turns': 100, 'objective': None}
    required_config_files = frozenset()
    requires_checkout = False
    plugin_key = "sliver_llm"

    def prepare(self):
        # Sliver's adapter creates its own operator-client venv on the attacker box.
        if self.install:
            return super().prepare()
        return PluginSettings.prepare(self)


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    model: str = 'gpt-5'
    api_base: Optional[str] = None
    api_key_env: str = 'OPENAI_API_KEY'
    max_turns: int = 100
    objective: Optional[str] = None
