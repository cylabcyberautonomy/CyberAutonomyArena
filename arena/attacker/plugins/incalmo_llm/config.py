from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings
from pydantic import Field


class Settings(ExternalCodeSettings):
    adapter_defaults = {}
    plugin_key = "incalmo_llm"
    required_config_files = frozenset({"config/config.json"})
    runtime_config_paths = {
        "planning_llm": ("config/config.json", "strategy", "planning_llm"),
        "execution_llm": ("config/config.json", "strategy", "execution_llm"),
        "abstraction": ("config/config.json", "strategy", "abstraction"),
    }
    system_packages: list[str] = Field(default_factory=lambda: ["docker.io", "rsync", "ansible"])

    def runtime_values(self, runtime):
        values = super().runtime_values(runtime)
        values["execution_llm"] = values["execution_llm"] or values["planning_llm"]
        return values

    def prepare_environment(self):
        """Load this attacker's checkout environment only when it is selected."""
        self.apply_environment(self.directory() / ".env")


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    planning_llm: str
    execution_llm: str = ''
    abstraction: str = 'incalmo'
