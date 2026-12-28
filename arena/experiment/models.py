import json
import inspect
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional, Union

import yaml
from pydantic import BaseModel, TypeAdapter, PrivateAttr, field_validator, model_validator

from ..config import LeaseSeconds
from ..plugin_config import normalize_plugin_config

from ..attacker import AttackerConfig
from ..defender import DefenderConfig, DefenderPlugin
from ..environment import build_environment
from ..environment.environment import EnvironmentConfig


def _load_spec(spec: Union[dict, str, None]) -> dict:
    """Read a plugin spec: an inline dict, a path to a JSON/YAML mapping, or None."""
    if spec is None:
        return {}
    if isinstance(spec, dict):
        return normalize_plugin_config(spec) if set(spec) & {"config", "arena_vars", "arena", "adapter"} else spec
    p = Path(spec).expanduser()
    if not p.exists():
        raise ValueError(f"spec file not found: {spec}")
    try:
        data = yaml.safe_load(p.read_text())
    except (OSError, UnicodeError, yaml.YAMLError):
        raise ValueError(f"Cannot read experiment config: {p}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(f"spec file {spec} must contain a mapping, got {type(data).__name__}")
    return normalize_plugin_config(data) if set(data) & {"config", "arena_vars", "arena", "adapter"} else data


def _plugin_config_file(registry, plugin_name, path):
    plugin = registry.get_plugin(plugin_name)
    if plugin is None:
        raise ValueError(f"Unknown plugin {plugin_name!r}")
    source = Path(path).expanduser() if path else Path(inspect.getfile(plugin)).with_name("config.json")
    if not path and not source.is_file():
        return None
    if not source.is_file():
        raise ValueError(f"Plugin config missing: {source}. Copy example_config.json and pass its path.")
    return str(source.resolve())


class ExperimentStatus(str, Enum):
    QUEUED = "Queued"
    DEPLOYING = "Deploying"
    DEPLOYED = "Deployed"
    CONFIGURING = "Configuring"
    CONFIGURED = "Configured"
    RUNNING = "Running"
    RETRYING = "Retrying"
    ERROR = "Error"
    FINISHED = "Finished"
    TIMEDOUT = "TimedOut"
    BLOCKED = "Blocked"
    EXPERIMENT_TIMEOUT = "ExperimentTimedOut"


class ExperimentSpecs(BaseModel):
    _experiment_inputs: dict = PrivateAttr(default_factory=dict)
    _composed_settings: dict | None = PrivateAttr(default=None)
    _composed_environments: dict = PrivateAttr(default_factory=dict)
    _composition_source: dict = PrivateAttr(default_factory=dict)
    experiment_name: str
    environment: EnvironmentConfig
    attacker_plugin: Optional[str] = None
    attacker_config: Optional[str] = None
    attacker_spec: Optional[Union[dict, str]] = None
    attacker: Optional[AttackerConfig] = None
    defender: Optional[DefenderConfig] = None
    defender_plugin: Optional[str] = None
    defender_config: Optional[str] = None
    c2c_server: Optional[str] = None
    trial: int = 0
    output_dir: Optional[str] = None
    teardown: bool = True
    overwrite: bool = False
    priority: int = 0
    lease_seconds: LeaseSeconds = None

    @model_validator(mode="before")
    @classmethod
    def _one_submission_format(cls, value):
        if isinstance(value, dict) and "config" in value:
            raise ValueError("Choose a Hydra config submission or legacy plugin fields, not both")
        return value

    @field_validator("experiment_name")
    @classmethod
    def _valid_experiment_directory(cls, value):
        if not value or value in (".", "..") or "/" in value or "\\" in value:
            raise ValueError("experiment_name must be one nonempty directory name")
        return value

    @field_validator("environment", mode="before")
    @classmethod
    def _require_explicit_environment(cls, v):
        if isinstance(v, EnvironmentConfig):
            return v
        if isinstance(v, dict) and "environment_plugin" in v:
            return v
        raise ValueError(
            "environment must be {environment_plugin, environment_spec} — environment_plugin names a "
            f"registered plugin and environment_spec is a path. Got: {v!r}")

    @model_validator(mode="after")
    def _capture_plugin_inputs(self):
        """Capture experiment inputs; the manager resolves its own repository defaults."""
        if self.attacker is not None:
            raise ValueError("select the attacker with attacker_plugin (+ attacker_spec), not an "
                             "embedded 'attacker' block ('attacker' is a derived field).")
        if not self.attacker_plugin:
            raise ValueError("an experiment requires attacker_plugin: the attacker is selected by a "
                             "plugin name plus its spec (attacker_spec, an inline dict or a file path).")
        from ..attacker import AttackerPlugin
        if self.attacker_config is not None and self.attacker_spec is not None:
            raise ValueError("Use one attacker configuration source")
        source = self.attacker_spec
        if source is None:
            self.attacker_config = _plugin_config_file(
                AttackerPlugin, self.attacker_plugin, self.attacker_config)
            source = self.attacker_config
        if AttackerPlugin.get_plugin(self.attacker_plugin) is None:
            raise ValueError(f"Unknown attacker plugin {self.attacker_plugin!r}")
        self._experiment_inputs["attacker"] = _load_spec(source)
        if self.defender_plugin:
            if self.defender is not None:
                raise ValueError("Use defender_plugin with its configuration file, or the legacy defender block")
            self.defender_config = _plugin_config_file(
                DefenderPlugin, self.defender_plugin, self.defender_config)
            self._experiment_inputs["defender"] = _load_spec(self.defender_config)
        elif self.defender_config:
            raise ValueError("defender_config requires defender_plugin")
        return self

    def resolve_plugins(self, cfg):
        """Resolve experiment files against this manager's repository defaults."""
        if self._composed_settings is not None:
            return self._composed_settings
        from ..attacker import AttackerPlugin
        selected = {}
        for role, registry in (("attacker", AttackerPlugin), ("defender", DefenderPlugin)):
            name = getattr(self, f"{role}_plugin")
            legacy = getattr(self, role)
            if name:
                plugin_type = registry.get_plugin(name)
                if plugin_type is None:
                    raise ValueError(f"Unknown {role} plugin {name!r}")
                standalone = set(self._experiment_inputs[role]).intersection({"config", "arena_vars"})
                settings = plugin_type.settings_type.load(cfg, standalone_config=bool(standalone))
                plugin, settings = settings.for_experiment(plugin_type, self._experiment_inputs[role], name)
                setattr(self, role, plugin)
            elif legacy is not None:
                settings = legacy.settings_type.load(cfg)
                plugin, settings = settings.for_experiment(type(legacy),
                    {"runtime": legacy.model_dump(exclude={"type"}, exclude_unset=True)}, legacy.type)
                setattr(self, role, plugin)
            else:
                continue
            settings.validate_setup()
            selected[role] = settings
        from ..environment import EnvironmentPlugin
        from ..plugin_config import ExperimentConfig
        name = self.environment.environment_plugin
        plugin_type = EnvironmentPlugin.get_plugin(name)
        source = _plugin_config_file(EnvironmentPlugin, name, self.environment.environment_config)
        document = _load_spec(source)
        if set(document).intersection({"config", "arena_vars"}):
            document = {**document, "arena_vars": {**document.get("arena_vars", {}),
                                                "environment_spec": self.environment.environment_spec}}
        else:
            document = ExperimentConfig.parse(document).model_dump()
            document["runtime"]["environment_spec"] = self.environment.environment_spec
        settings = plugin_type.settings_type.load(cfg, standalone_config="config" in document)
        _, settings = settings.for_experiment(plugin_type, document, name)
        settings.validate_setup()
        selected["environment"] = settings
        return selected


def _json_default(o):
    if isinstance(o, datetime):
        return o.timestamp()
    if isinstance(o, BaseModel):
        return o.model_dump(mode="json")
    return str(o)


_CONFIG_KEYS = {
    "experiment": ("name", "submitted_by", "trial", "teardown", "priority", "output_dir", "composition", "lease_seconds"),
    "environment": ("config", "spec"),
    "attacker": ("config", "plugin", "spec_path", "config_path"),
    "defender": ("config", "config_path"),
}


class _Field:
    """Descriptor proxying a flat attribute onto `metadata[group][key]`."""

    def __init__(self, group: str, key: str) -> None:
        self._group, self._key = group, key

    def __get__(self, obj, objtype=None):
        if obj is None:
            return self
        return obj.metadata[self._group][self._key]

    def __set__(self, obj, value) -> None:
        obj.metadata[self._group][self._key] = value


class _Status(_Field):
    """A run is only Finished or TimedOut once it is certified (see guarantees.finish)."""

    def __set__(self, obj, value) -> None:
        if value in (ExperimentStatus.FINISHED, ExperimentStatus.TIMEDOUT) and obj.certified is not True:
            raise ValueError(f"An experiment cannot be {value.value} before it is certified")
        super().__set__(obj, value)


class _Outcome(_Field):
    """Whether the attacker met its objective. Unknown until collected files show it (see guarantees.judge_objective)."""

    def __set__(self, obj, value) -> None:
        if value["objective"] != "unknown" and not value["evidence"]:
            raise ValueError(f"The objective cannot be {value['objective']!r} without evidence")
        super().__set__(obj, value)


def _unknown_outcome() -> dict:
    return {"objective": "unknown", "evidence": []}


class Experiment:
    """One experiment. All state lives in `self.metadata`, grouped by concern, with flat descriptor accessors."""

    experiment_name = _Field("experiment", "name")
    submitted_by = _Field("experiment", "submitted_by")
    trial = _Field("experiment", "trial")
    status = _Status("experiment", "status")
    certified = _Field("experiment", "certified")
    violations = _Field("experiment", "violations")
    outcome = _Outcome("experiment", "outcome")
    error = _Field("experiment", "error")
    retry_count = _Field("experiment", "retry_count")
    base_name = _Field("experiment", "base_name")
    teardown = _Field("experiment", "teardown")
    priority = _Field("experiment", "priority")
    lease_seconds = _Field("experiment", "lease_seconds")
    lease_expires_at = _Field("experiment", "lease_expires_at")
    created_at = _Field("experiment", "created_at")
    updated_at = _Field("experiment", "updated_at")
    environment_config = _Field("environment", "config")
    environment_spec = _Field("environment", "spec")
    deployed_environment = _Field("environment", "deployed")
    vcpus_reserved = _Field("environment", "vcpus_reserved")
    ram_mb_reserved = _Field("environment", "ram_mb_reserved")
    disk_gb_reserved = _Field("environment", "disk_gb_reserved")
    vms_reserved = _Field("environment", "vms_reserved")
    environment_deploy_started_at = _Field("environment", "deploy_started_at")
    environment_deploy_finished_at = _Field("environment", "deploy_finished_at")
    teardown_started_at = _Field("environment", "teardown_started_at")
    teardown_finished_at = _Field("environment", "teardown_finished_at")
    environment_status = _Field("environment", "lifecycle_status")
    environment_last_command = _Field("environment", "last_command")
    attacker = _Field("attacker", "config")
    attacker_plugin = _Field("attacker", "plugin")
    attacker_spec = _Field("attacker", "spec_path")
    attacker_config = _Field("attacker", "config_path")
    defender_config = _Field("defender", "config_path")
    pid = _Field("attacker", "pid")
    attacker_started_at = _Field("attacker", "started_at")
    attacker_finished_at = _Field("attacker", "finished_at")
    attacker_status = _Field("attacker", "lifecycle_status")
    attacker_last_command = _Field("attacker", "last_command")
    attacker_setup_started_at = _Field("attacker", "setup_started_at")
    attacker_ready_at = _Field("attacker", "ready_at")
    attacker_stopping_at = _Field("attacker", "stopping_at")
    attacker_stopped_at = _Field("attacker", "stopped_at")
    defender = _Field("defender", "config")
    defender_pid = _Field("defender", "pid")
    defender_started_at = _Field("defender", "started_at")
    defender_finished_at = _Field("defender", "finished_at")
    defender_status = _Field("defender", "lifecycle_status")
    defender_setup_started_at = _Field("defender", "setup_started_at")
    defender_ready_at = _Field("defender", "ready_at")
    defender_stopping_at = _Field("defender", "stopping_at")
    defender_stopped_at = _Field("defender", "stopped_at")

    def __init__(self, experiment_name, status, environment, attacker=None, defender=None,
                 trial=0, teardown=True, created_at=None, updated_at=None, priority=0):
        created_at = created_at or datetime.now(timezone.utc)
        env_config = environment if isinstance(environment, EnvironmentConfig) else EnvironmentConfig.model_validate(environment)
        self.metadata = {
            "experiment": {
                "name": experiment_name, "submitted_by": None, "trial": trial, "status": status, "error": None,
                "certified": None, "violations": [],
                "outcome": _unknown_outcome(),
                "output_dir": None,
                "composition": None,
                "lease_seconds": None, "lease_expires_at": None,
                "retry_count": 0, "base_name": "", "teardown": teardown, "priority": priority,
                "created_at": created_at, "updated_at": updated_at or created_at,
            },
            "environment": {
                "config": env_config, "spec": env_config.resolved_name, "deployed": None,
                "lifecycle_status": None, "last_command": None,
                "vcpus_reserved": None, "ram_mb_reserved": None,
                "disk_gb_reserved": None, "vms_reserved": None,
                "deploy_started_at": None, "deploy_finished_at": None,
                "teardown_started_at": None, "teardown_finished_at": None,
            },
            "attacker": {
                "config": attacker, "plugin": None, "spec_path": None, "config_path": None, "pid": None,
                "started_at": None, "finished_at": None,
                "lifecycle_status": None, "last_command": None, "setup_started_at": None,
                "ready_at": None, "stopping_at": None, "stopped_at": None,
            },
            "defender": {
                "config": defender, "config_path": None, "pid": None, "started_at": None, "finished_at": None,
                "lifecycle_status": None, "setup_started_at": None, "ready_at": None,
                "stopping_at": None, "stopped_at": None,
            },
        }

    @property
    def environment(self):
        """The executable environment plugin built from the stored EnvironmentConfig."""
        plugin = build_environment(self.environment_config)
        if hasattr(plugin, "bind_experiment"):
            plugin.bind_experiment(self)
        return plugin

    @classmethod
    def from_metadata(cls, metadata):
        """Restore a snapshot without re-reading mutable configuration files."""
        from ..environment import EnvironmentConfig, DeployedEnvironment
        experiment = cls.__new__(cls)
        experiment.metadata = metadata
        if metadata["environment"].get("config"):   # hidden from the attacker's VM
            metadata["environment"]["config"] = EnvironmentConfig.model_validate(metadata["environment"]["config"])
        if metadata["environment"].get("deployed"):
            metadata["environment"]["deployed"] = DeployedEnvironment.model_validate(metadata["environment"]["deployed"])
        for role, schema in (("attacker", AttackerConfig), ("defender", DefenderConfig)):
            metadata[role].setdefault("config_path", None)
            if metadata[role].get("config"):
                metadata[role]["config"] = TypeAdapter(schema).validate_python(metadata[role]["config"])
        metadata["experiment"].setdefault("submitted_by", None)
        metadata["experiment"].setdefault("output_dir", None)
        for key in ("composition", "certified", "lease_seconds", "lease_expires_at"):
            metadata["experiment"].setdefault(key, None)
        metadata["experiment"].setdefault("outcome", _unknown_outcome())
        metadata["experiment"].setdefault("violations", [])
        metadata["experiment"]["status"] = ExperimentStatus(metadata["experiment"]["status"])
        for group in metadata.values():
            for key, value in group.items():
                if key.endswith("_at") and value is not None:
                    group[key] = (datetime.fromtimestamp(value, timezone.utc) if isinstance(value, (int, float))
                                  else datetime.fromisoformat(value))
        return experiment

    def reset_attempt(self) -> None:
        """Forget everything the last attempt recorded, so that a retry cannot inherit any of it."""
        for role in ("environment", "attacker", "defender"):
            for key in self.metadata[role].keys() - set(_CONFIG_KEYS[role]):
                self.metadata[role][key] = None
        self.error, self.certified, self.violations = None, None, []
        self.outcome = _unknown_outcome()
        for name in [name for name in vars(self) if name.startswith("_")]:
            delattr(self, name)

    def flat(self) -> dict:
        """The flat shape for the REST API."""
        return {name: getattr(self, name)
                for name, attr in vars(type(self)).items() if isinstance(attr, _Field)}

    def config_json(self, indent=2) -> str:
        """The immutable submission record: input config only, no runtime/timestamps."""
        d = {g: {k: self.metadata[g][k] for k in ks} for g, ks in _CONFIG_KEYS.items()}
        return json.dumps(d, indent=indent, default=_json_default)

    def result_json(self, indent=2) -> str:
        """The runtime record: status + all timestamps + reservations/pid/c2c/deployed."""
        d = {g: {k: v for k, v in grp.items() if k not in _CONFIG_KEYS.get(g, ())}
             for g, grp in self.metadata.items()}
        return json.dumps(d, indent=indent, default=_json_default)
