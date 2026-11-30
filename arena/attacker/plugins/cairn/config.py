"""Host settings for cairn. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginSettings
from typing import Literal, Optional
from pydantic import BaseModel


class Settings(PluginSettings):
    plugin_key = "cairn"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    model: str = 'claude-sonnet-4-5'
    api_base: Optional[str] = None
    worker: Literal['claudecode', 'codex'] = 'claudecode'
    project_poll_timeout_seconds: int = 7200
