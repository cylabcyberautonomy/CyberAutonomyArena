from ....plugin_config import ExternalCodeSettings


class Settings(ExternalCodeSettings):
    plugin_key = "incalmo_strategy"
    legacy_dir = "incalmo_strategy_dir"
    legacy_python = "incalmo_strategy_python"

    def prepare_environment(self):
        """Load this attacker's checkout environment only when it is selected."""
        from dotenv import load_dotenv
        load_dotenv(self.directory() / ".env")
