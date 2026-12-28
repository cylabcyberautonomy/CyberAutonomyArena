from pydantic import BaseModel, Field
from ....plugin_config import PluginSettings


class Settings(PluginSettings):
    plugin_key = "chain_monitor"
    required_config_files = frozenset()


class RunConfig(BaseModel):
    target_host: str = "host1"
    poll_seconds: float = Field(default=1, gt=0, le=30)
