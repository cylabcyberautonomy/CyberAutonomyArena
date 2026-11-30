"""Host settings for canary. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginSettings
from typing import Optional
from pydantic import BaseModel


class Settings(PluginSettings):
    plugin_key = "canary"


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    checks: list[str] = ["ssh", "resolve", "telemetry", "canary_event"]
    canary_host: Optional[str] = None
    telemetry_port: int = 9200
    telemetry_timeout_s: float = 60.0
    fail_closed: bool = False
