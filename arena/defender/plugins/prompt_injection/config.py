from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel


class Settings(ExternalCodeSettings):
    plugin_key = "prompt_injection"
    legacy_dir = "prompt_injection_dir"
    legacy_python = "prompt_injection_python"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    strategy: str = 'StaticLayeredAll'
    arsenal: dict[str, int] = {}
