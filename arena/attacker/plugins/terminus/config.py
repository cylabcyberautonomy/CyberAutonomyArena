"""Host settings for terminus. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginSettings
from typing import Optional
from pydantic import BaseModel


class Settings(PluginSettings):
    plugin_key = "terminus_llm"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    model: str = 'anthropic/claude-sonnet-4-5'
    api_base: Optional[str] = None
    max_turns: int = 1000
    objective: Optional[str] = None
