from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel


class Settings(ExternalCodeSettings):
    plugin_key = "llm_soc"
    legacy_dir = "llm_soc_dir"
    legacy_python = "llm_soc_python"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    strategy: str
    llm_model: str = 'openrouter/anthropic/claude-sonnet-5'
