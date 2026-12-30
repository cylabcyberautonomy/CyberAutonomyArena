import logging
import os
from pathlib import Path
from typing import Annotated, Any, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator
from .remote import SSHHost

# How long an experiment outlives the last sign of life of the client that submitted it. See experiment/leases.py.
LeaseSeconds = Annotated[Optional[float], Field(gt=0, le=86400, allow_inf_nan=False, description=(
    "Delete the experiment and its range when the client does not send POST /experiments/{name}/lease for this many "
    "seconds. The first period starts at submission. Leave it out to keep the experiment until it ends or is deleted."))]

_HERE = Path(__file__).parent.parent
_DEFAULT_CONFIG_PATH = _HERE / "config" / "config.yaml"
_LEGACY_CONFIG_PATH = _HERE / "config.yaml"


def _default_config_path() -> Path:
    """config/config.yaml, else a legacy repo-root config.yaml, else the current path for a clear error."""
    if not _DEFAULT_CONFIG_PATH.exists() and _LEGACY_CONFIG_PATH.exists():
        logging.getLogger(__name__).warning(
            "Loading config from the legacy path %s; move it to %s", _LEGACY_CONFIG_PATH, _DEFAULT_CONFIG_PATH)
        return _LEGACY_CONFIG_PATH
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
    experiment_timeout_seconds: Optional[float] = 21600  # 6 hours from the start of deployment; None or 0 = no limit
    # The orchestration VM deletes a range by itself this long after its deployment started, also when this manager is
    # off (arena/range_limit.py). None = no limit. A range submitted with teardown: false has none either.
    max_range_hours: Optional[float] = Field(default=48, gt=0, allow_inf_nan=False)
    ansible_verbosity: int = int(os.environ.get("ANSIBLE_VERBOSITY", "0"))
    defender_ready_timeout_seconds: float = 1800
    attacker_setup_started_timeout_seconds: float = 120
    _env_backend: Any = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _range_outlives_its_experiment(self):
        longest = (self.experiment_timeout_seconds or 0) / 3600
        if self.max_range_hours is not None and self.max_range_hours <= longest:
            raise ValueError(
                f"max_range_hours ({self.max_range_hours:g}) must be longer than experiment_timeout_seconds "
                f"({longest:g} hours), or a range could be deleted while its experiment still runs. Raise "
                "max_range_hours, lower experiment_timeout_seconds, or set max_range_hours to null for no limit")
        return self

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "ExperimentManagerConfig":
        """Load config from an explicit path, else $EXPERIMENT_MANAGER_CONFIG, else config.yaml."""
        if path is None:
            env = os.environ.get("EXPERIMENT_MANAGER_CONFIG")
            path = Path(env) if env else _default_config_path()
        with open(path) as f:
            data = yaml.safe_load(f)
        from .legacy_config import migrate
        data, backend = migrate(data or {})
        # Explicit setup references are relative to the arena configuration file.
        for key, value in (data.get("plugins") or {}).items():
            if isinstance(value, str):
                source = Path(value).expanduser()
                data["plugins"][key] = str((Path(path).resolve().parent / source).resolve())
        cfg = cls(**data)
        if backend:
            from .environment.config import EnvBackendConfig
            cfg._env_backend = EnvBackendConfig(**backend)
        return cfg
