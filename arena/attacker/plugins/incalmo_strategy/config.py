from ....plugin_config import ExternalCodeSettings
from typing import Optional
from pydantic import BaseModel, Field


class Settings(ExternalCodeSettings):
    plugin_key = "incalmo_strategy"
    system_packages: list[str] = Field(default_factory=lambda: ["docker.io", "rsync", "ansible"])
    legacy_dir = "incalmo_strategy_dir"
    legacy_python = "incalmo_strategy_python"

    def prepare_environment(self):
        """Load this attacker's checkout environment only when it is selected."""
        self.apply_environment(self.directory() / ".env")


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    strategy: str
    script_path: Optional[str] = None
