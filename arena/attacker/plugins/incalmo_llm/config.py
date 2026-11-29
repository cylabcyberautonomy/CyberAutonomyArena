from ....plugin_config import ExternalCodeSettings


class Settings(ExternalCodeSettings):
    plugin_key = "incalmo_llm"
    legacy_dir = "incalmo_llm_dir"
    legacy_python = "incalmo_llm_python"

    def prepare_environment(self):
        """Load this attacker's checkout environment only when it is selected."""
        from dotenv import load_dotenv
        load_dotenv(self.directory() / ".env")
