import logging
import os
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field
from .remote import SSHHost

_HERE = Path(__file__).parent.parent
_DEFAULT_CONFIG_PATH = _HERE / "config" / "config.yaml"
# Pre-config/ layout. Honoured so a host can pull the config/ move before relocating its own
# config.yaml; remove once every box has moved. Config load happens before clean_slate, so a
# miss here aborts startup rather than running against backend defaults.
_LEGACY_CONFIG_PATH = _HERE / "config.yaml"


def _default_config_path() -> Path:
    """config/config.yaml, else the legacy repo-root config.yaml, else the new path (so the
    FileNotFoundError names where the file is meant to live)."""
    if _DEFAULT_CONFIG_PATH.exists():
        return _DEFAULT_CONFIG_PATH
    if _LEGACY_CONFIG_PATH.exists():
        logging.getLogger(__name__).warning(
            "Loading config from the legacy path %s; move it to %s",
            _LEGACY_CONFIG_PATH, _DEFAULT_CONFIG_PATH)
        return _LEGACY_CONFIG_PATH
    return _DEFAULT_CONFIG_PATH


class ExperimentManagerConfig(BaseModel):
    model_config = ConfigDict(extra="allow")
    plugins: dict[str, dict] = Field(default_factory=dict)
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

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "ExperimentManagerConfig":
        """Load config from an explicit path, else $EXPERIMENT_MANAGER_CONFIG, else config.yaml."""
        if path is None:
            env = os.environ.get("EXPERIMENT_MANAGER_CONFIG")
            path = Path(env) if env else _default_config_path()
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data)
