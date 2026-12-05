from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings
from pydantic import Field
from pathlib import Path


class Settings(ExternalCodeSettings):
    adapter_defaults = {'response_mode': 'kill', 'poll_interval': 15.0, 'planted_data_paths': []}
    required_config_files = frozenset()
    plugin_key = "velociraptor"
    runtime_bin_dirs: list[Path] = Field(default_factory=lambda: [Path("bin")])
    system_packages: list[str] = Field(default_factory=lambda: ["ansible"])

    def prepare(self):
        super().prepare()
        binary = self.directory() / "bin" / "velociraptor"
        if not binary.is_file():
            (self.directory() / ".arena-installed").unlink(missing_ok=True)
            raise ValueError(f"Build {binary} using the plugin's install command list")


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    response_mode: str = 'kill'
    poll_interval: float = 15.0
    planted_data_paths: list[str] = []
