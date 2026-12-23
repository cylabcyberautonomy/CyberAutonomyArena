from pydantic import BaseModel, Field

from ....plugin_config import PluginSettings


class Settings(PluginSettings):
    plugin_key = "tool_critic"
    required_config_files = frozenset()


class RunConfig(BaseModel):
    execution: str = "dispatch"
    bind_host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    environment_id: str = "arena-attacker"
    data_object: str = "data_host1.json"
    objective: str = ""
