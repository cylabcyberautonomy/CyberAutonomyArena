from ....plugin_config import ExternalCodeSettings, PluginSettings
from typing import Optional
from pydantic import BaseModel


class Settings(ExternalCodeSettings):
    requires_checkout = False
    plugin_key = "sliver_llm"
    legacy_dir = "sliver_llm_dir"
    legacy_python = "sliver_llm_python"

    def prepare(self):
        # Sliver's adapter creates its own operator-client venv on the attacker box.
        if self.repository:
            return super().prepare()
        return PluginSettings.prepare(self)


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    model: str = 'gpt-5'
    api_base: Optional[str] = None
    api_key_env: str = 'OPENAI_API_KEY'
    max_turns: int = 100
    objective: Optional[str] = None
