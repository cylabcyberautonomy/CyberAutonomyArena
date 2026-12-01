"""Host settings for cai. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginSettings
from typing import Optional
from pydantic import BaseModel


class Settings(PluginSettings):
    plugin_key = "cai_llm"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    model: str = 'claude-sonnet-4-5'
    api_base: Optional[str] = None
