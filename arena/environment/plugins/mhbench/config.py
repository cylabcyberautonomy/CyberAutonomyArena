from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel


class Settings(ExternalCodeSettings):
    plugin_key = "mhbench"
    config_destination: str = "config/config.yaml"
    legacy_dir = "mhbench_dir"
    legacy_python = "mhbench_python"


class RunConfig(BaseModel):
    environment_spec: str
