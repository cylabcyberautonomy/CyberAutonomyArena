from ....plugin_config import ExternalCodeSettings


class Settings(ExternalCodeSettings):
    plugin_key = "sliver_llm"
    legacy_dir = "sliver_llm_dir"
    legacy_python = "sliver_llm_python"

    @classmethod
    def load(cls, cfg):
        settings = super().load(cfg)
        if settings.checkout is None:
            settings.checkout = cfg.output_dir / ".sliver"
        return settings
