from typing import Literal, Optional

from pydantic import Field

from ....plugin_config import ExternalCodeSettings, PluginRunConfig

Confidence = Literal["high", "medium", "low"]


class Settings(ExternalCodeSettings):
    adapter_defaults = {"llm_backend": "openrouter", "llm_model": "anthropic/claude-sonnet-5"}
    plugin_key = "agentic_soc"
    required_config_files = frozenset()


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    # Provider and model, as named by the investigator's LLM_BACKEND and LLM_MODEL. The key is LLM_API_KEY in .env.
    llm_backend: str = "openrouter"
    llm_model: str = "anthropic/claude-sonnet-5"
    llm_url: Optional[str] = None
    llm_max_tokens: int = Field(default=32000, ge=1000)
    # Seconds between checks for new alerts, and for reports that need an investigation.
    poll_seconds: float = Field(default=60, ge=5, le=3600)
    # Triage reports investigated: malicious verdicts at these confidences, and optionally inconclusive ones.
    investigate_confidence: list[Confidence] = Field(default=["high", "medium"], min_length=1)
    investigate_inconclusive: bool = True
    max_investigations_per_hour: int = Field(default=20, ge=1)
    # Limits for one investigation.
    investigation_max_steps: int = Field(default=25, ge=2)
    investigation_max_minutes: int = Field(default=15, ge=1)
    investigation_token_budget: int = Field(default=300000, ge=10000)
