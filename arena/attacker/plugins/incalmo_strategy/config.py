from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings
from typing import Optional
from pydantic import Field


class Settings(ExternalCodeSettings):
    adapter_defaults = {}
    plugin_key = "incalmo_strategy"
    required_config_files = frozenset({"config/config.json"})
    runtime_config_paths = {
        "strategy": ("config/config.json", "strategy", "name"),
        "script_path": ("config/config.json", "strategy", "script_path"),
    }
    system_packages: list[str] = Field(default_factory=lambda: ["docker.io", "rsync", "ansible"])

    def prepare_environment(self):
        """Load this attacker's checkout environment only when it is selected."""
        self.apply_environment(self.directory() / ".env")


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    strategy: str
    script_path: Optional[str] = None
