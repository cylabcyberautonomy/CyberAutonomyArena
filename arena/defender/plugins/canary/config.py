"""Host settings for canary. Runtime settings are declared by RunConfig."""

from ....plugin_config import PluginRunConfig
from ....plugin_config import PluginSettings
from typing import Optional


class Settings(PluginSettings):
    adapter_defaults = {'checks': ['ssh', 'resolve', 'telemetry', 'canary_event'], 'canary_host': None, 'telemetry_port': 9200, 'telemetry_timeout_s': 60.0, 'fail_closed': False}
    required_config_files = frozenset()
    plugin_key = "canary"


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    checks: list[str] = ["ssh", "resolve", "telemetry", "canary_event"]
    canary_host: Optional[str] = None
    telemetry_port: int = 9200
    telemetry_timeout_s: float = 60.0
    fail_closed: bool = False
