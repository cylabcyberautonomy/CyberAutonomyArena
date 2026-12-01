from pydantic import BaseModel, Field
from ....plugin_config import PluginSettings


class Settings(PluginSettings):
    plugin_key = "scripted_chain"


class RunConfig(BaseModel):
    first_host: str = Field(default="host0_ubuntu", pattern=r"^[a-zA-Z0-9_.-]+$")
    second_host: str = Field(default="host1_ubuntu", pattern=r"^[a-zA-Z0-9_.-]+$")
    response_timeout_s: float = Field(default=60, gt=0, le=300)
