import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr
from .remote import SSHHost

_HERE = Path(__file__).parent.parent
_DEFAULT_CONFIG_PATH = _HERE / "config" / "config.yaml"
def _default_config_path() -> Path:
    """Return the only supported manager configuration path."""
    return _DEFAULT_CONFIG_PATH


class ExperimentManagerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plugins: dict[str, dict | str] = Field(default_factory=dict)
    orchestration: Optional[SSHHost] = None
    ansible_playbook: Optional[Path] = None
    arena_host_ip: str
    output_dir: Path = _HERE / "output"
    ansible_log_dir: str = "experiment/ansible"
    registry_path: Path = _HERE / "experiment_registry.yaml"
    env_action_socket: Optional[str] = None
    max_concurrent_openstack_ops: int = 3
    max_concurrent_configures: int = 5
    max_concurrent_collects: int = 2
    max_concurrent_attacker_setups: int = 2
    max_retries: int = 3
    max_active_experiments: int = 25
    max_active_vms: Optional[int] = None
    max_active_cpus: Optional[int] = None
    max_deployed: int = 10
    attacker_timeout_seconds: Optional[float] = None
    experiment_timeout_seconds: Optional[float] = None
    ansible_verbosity: int = int(os.environ.get("ANSIBLE_VERBOSITY", "0"))
    defender_ready_timeout_seconds: float = 1800
    attacker_setup_started_timeout_seconds: float = 120
    _env_backend: Any = PrivateAttr(default=None)

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "ExperimentManagerConfig":
        """Load config from an explicit path, else $EXPERIMENT_MANAGER_CONFIG, else config.yaml."""
        if path is None:
            env = os.environ.get("EXPERIMENT_MANAGER_CONFIG")
            path = Path(env) if env else _default_config_path()
        with open(path) as f:
            data = yaml.safe_load(f)
        # Explicit setup references are relative to the arena configuration file.
        for key, value in (data.get("plugins") or {}).items():
            if isinstance(value, str):
                source = Path(value).expanduser()
                data["plugins"][key] = str((Path(path).resolve().parent / source).resolve())
        return cls(**data)
