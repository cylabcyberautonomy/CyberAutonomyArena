from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel, Field


class Settings(ExternalCodeSettings):
    plugin_key = "velociraptor"
    legacy_dir = "velociraptor_dir"
    python_required = False
    system_packages: list[str] = Field(default_factory=lambda: ["ansible"])

    def prepare(self):
        super().prepare()
        binary = self.directory() / "bin" / "velociraptor"
        if not binary.is_file():
            (self.directory() / ".arena-installed").unlink(missing_ok=True)
            raise ValueError(f"Build {binary} using the plugin's install command list")


class RunConfig(BaseModel):
    """User-authored experiment settings for this plugin."""

    response_mode: str = 'kill'
    poll_interval: float = 15.0
    planted_data_paths: list[str] = []
