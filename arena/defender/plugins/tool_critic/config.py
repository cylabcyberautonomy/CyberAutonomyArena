from pydantic import BaseModel, Field

from ....plugin_config import PluginSettings


class Settings(PluginSettings):
    plugin_key = "defender_tool_critic"
    required_config_files = frozenset()


class RunConfig(BaseModel):
    """Runtime settings for the defender tool-critic step host.

    execution="state" (default) is an offline JSON-only dry-run that edits local
    defender_state.json and does NOT perform any defense on the environment.
    Use execution="dispatch" to issue real AddHost/RebuildHost env actions.
    """

    execution: str = Field(
        default="state",
        description="Offline JSON-only dry-run ('state', performs NO defense) or live env-action 'dispatch'.",
    )
    bind_host: str = "127.0.0.1"
    port: int = Field(default=8766, ge=1, le=65535)
    environment_id: str = "arena-defender-tool-critic"
    objective: str = ""
    env_action_url: str = ""
    env_action_token: str = ""
