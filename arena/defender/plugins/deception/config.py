from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel


class Settings(ExternalCodeSettings):
    plugin_key = "deception"
    legacy_dir = "deception_dir"
    legacy_python = "deception_python"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    strategy: str
    arsenal: dict[str, int] = {}
