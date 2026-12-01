from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel
import os


class Settings(ExternalCodeSettings):
    plugin_key = "mhbench"
    config_destination: str = "config/config.yaml"
    legacy_dir = "mhbench_dir"
    legacy_python = "mhbench_python"

    def prepare(self):
        super().prepare()
        # ansible-runner launches ansible-playbook by name from MHBench's venv.
        os.environ["PATH"] = str(self.interpreter().parent) + os.pathsep + os.environ.get("PATH", "")


class RunConfig(BaseModel):
    environment_spec: str
