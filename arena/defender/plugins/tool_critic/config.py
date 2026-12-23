from pydantic import BaseModel, Field

from ....plugin_config import PluginSettings


class Settings(PluginSettings):
    plugin_key = "defender_tool_critic"
    required_config_files = frozenset()


class RunConfig(BaseModel):
    execution: str = "state"
    bind_host: str = "127.0.0.1"
    port: int = Field(default=8766, ge=1, le=65535)
    environment_id: str = "arena-defender-tool-critic"
    objective: str = ""
    env_action_url: str = ""
    env_action_token: str = ""
