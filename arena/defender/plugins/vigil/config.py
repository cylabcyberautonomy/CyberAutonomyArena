from typing import Optional

from pydantic import field_validator

from ....plugin_config import ExternalCodeSettings, PluginRunConfig

PRIORITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")


class Settings(ExternalCodeSettings):
    plugin_key = "vigil"
    required_config_files = frozenset()

    def uses_python(self, destination=None) -> bool:
        """Vigil's own start.sh builds its interpreter and environment, so the arena must not."""
        return False


class RunConfig(PluginRunConfig):
    """User-authored experiment settings for this plugin."""

    llm_model: str = "anthropic/claude-haiku-4.5"   # an OpenRouter model id, for every Vigil component
    triage_model: Optional[str] = None              # a different (cheaper) model for the per-finding triage
    autoops: bool = True                            # investigate what triage escalates, unattended
    approvals: str = "record"                       # "record" proposed actions | "always_approve": approve + execute
    min_priority: str = "warning"                   # the least severe Falco priority that becomes a finding
    dedupe_window_s: float = 300.0                  # repeats of a rule on a host inside it are folded
    poll_interval: float = 15.0
    max_cost_per_investigation: float = 5.0         # USD; Vigil's own AutoOps limits
    max_hourly_cost: float = 20.0
    # Docker + Node + image build + npm on a bare box. The arena's defender_ready_timeout_seconds (1800) covers
    # this and the steps before it: raise both together.
    install_timeout_s: int = 1500

    @field_validator("approvals", mode="before")
    @classmethod
    def _one_approval_mode(cls, value):
        value = (value[0] if value else "record") if isinstance(value, list) else value
        if value not in ("record", "always_approve"):
            raise ValueError('approvals must be "record" or "always_approve"')
        return value

    @field_validator("min_priority")
    @classmethod
    def _known_priority(cls, value):
        if value.lower() not in PRIORITIES:
            raise ValueError(f"min_priority must be a Falco priority: {', '.join(PRIORITIES)}")
        return value.lower()

    @field_validator("llm_model", "triage_model")
    @classmethod
    def _openrouter_id(cls, value):
        # The other defenders write "openrouter/<vendor>/<model>"; Vigil's provider takes the bare id.
        return value.removeprefix("openrouter/") if value else value
