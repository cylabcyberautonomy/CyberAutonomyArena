from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel, ConfigDict, Field
from ipaddress import IPv4Network
from ...config import EnvBackendConfig
from pathlib import Path
from typing import Annotated, ClassVar


class Settings(ExternalCodeSettings):
    config_argument: ClassVar[str] = "--config"
    requires_repository_lease: ClassVar[bool] = False
    adapter_defaults = {'environment_spec': 'environments/instrumented/equifax_small_instrumented.json'}
    plugin_key = "mhbench"
    native_config_filename = "repository.yaml"
    required_config_files = frozenset({"config/config.yaml"})
    backend: EnvBackendConfig = Field(default_factory=EnvBackendConfig)

    def config_destination(self):
        return self.backend.mhbench_config or "config/config.yaml"

    def required_destinations(self):
        return frozenset({self.config_destination()})

    def with_config(self, document):
        from ....plugin_config import normalize_plugin_config
        document = normalize_plugin_config(document)
        document = {**document, "arena_vars": dict(document["arena_vars"])}
        backend = document["arena_vars"].pop("backend", None)
        settings = self
        if backend is not None:
            from ....plugin_config import merge_config
            settings = self.model_copy(update={"backend": EnvBackendConfig.model_validate(
                merge_config(self.backend.model_dump(), backend))})
        return ExternalCodeSettings.with_config(settings, document)

    def for_experiment(self, plugin_type, document, plugin_name=None):
        plugin, selected = super().for_experiment(plugin_type, document, plugin_name)
        from ....plugin_config import read_config_object
        name = selected.backend.mhbench_config or "config/config.yaml"
        native = read_config_object(selected.repository_files[name], name)
        backend = selected.backend.model_copy(deep=True)
        if "backend" in native:
            if native["backend"] not in ("gcp", "openstack"):
                raise ValueError("MHBench native backend must select gcp or openstack")
            backend.cloud_backend = str(native["backend"])
        cloud = self.resolved_environment().get("OS_CLOUD")
        if cloud:
            backend.os_cloud = cloud
        selected.backend = backend
        # EnvironmentConfig retains the topology identity, while remote calls receive
        # this snapshotted Settings object. Preserve validated adapter-only policy here.
        selected.experiment_defaults = {**selected.experiment_defaults,
            "runtime_egress": plugin.runtime_egress.model_dump(mode="json") if plugin.runtime_egress else None}
        return plugin, selected

    def resolved_files(self):
        files = super().resolved_files()
        selected = self.backend.mhbench_config
        if selected and selected not in files:
            raise ValueError(f"MHBench must supply config_files for its selected backend config: {selected}")
        return files

    def prepare(self):
        import os
        super().prepare()
        os.environ["OS_CLOUD"] = self.backend.os_cloud

    def input_directory(self):
        # The SSH transport gives each request its own env_file and staged inputs.
        return Path(self.env_file).resolve().parent / "mhbench-inputs"

    def input_path(self, name):
        if name in self.resolved_files():
            return self.input_directory() / name
        path = Path(name).expanduser()
        return path if path.is_absolute() else self.directory() / path

    def runtime_config_path(self):
        return self.input_path(self.config_destination())

    def prepare_inputs(self, destination):
        """Use request-private files; never replace the shared checkout's config or .env."""
        import yaml
        from ....secret_environment import stage_repository_file, remember_config
        files = self.resolved_files()
        paths = {name: self.input_directory() / name for name in files if name != ".env"}

        def redirect(value):
            if isinstance(value, dict):
                return {key: redirect(item) for key, item in value.items()}
            if isinstance(value, list):
                return [redirect(item) for item in value]
            if isinstance(value, str) and str(Path(value)) in paths:
                return str(paths[str(Path(value))])
            return value

        for name, path in paths.items():
            if not path.resolve().is_relative_to(self.input_directory().resolve()):
                raise ValueError("MHBench input path escapes its request directory")
            content = files[name]
            if name == self.config_destination():
                native = yaml.safe_load(content)
                remember_config(native)
                content = yaml.safe_dump(redirect(native), sort_keys=False)
            stage_repository_file(path, content.encode())
        # Provider libraries also select credential/config files via environment
        # variables. Redirect supplied relative input paths in this process only.
        self.model_copy(update={"env_file": None, "environment": {
            key: redirect(value) for key, value in self.resolved_environment().items()
        }}).apply_environment()

    def dependency_extras(self):
        # A shared installation supports either backend without another run's sync
        # removing its optional dependencies midway through execution.
        return [*super().dependency_extras(), "gcp"]

    @classmethod
    def load(cls, cfg, **kwargs):
        settings = super().load(cfg, **kwargs)
        # Migrate old arena-level backend settings only when this plugin has none.
        if "backend" not in settings.model_fields_set:
            legacy = {key: getattr(cfg, key) for key in EnvBackendConfig.model_fields
                      if getattr(cfg, key, None) is not None}
            injected = getattr(cfg, "_env_backend", None)
            if injected is not None:
                legacy.update(injected.model_dump() if isinstance(injected, BaseModel) else injected)
            if legacy:
                settings.backend = EnvBackendConfig.model_validate(legacy)
        return settings


def env_backend(cfg):
    return Settings.load(cfg).backend


class EgressDestination(BaseModel):
    """One TCP destination outside the range that the attacker may reach at runtime."""
    model_config = ConfigDict(extra="forbid")
    cidr: IPv4Network
    ports: list[Annotated[int, Field(ge=1, le=65535)]] = Field(min_length=1)


class RuntimeEgressPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Empty means the attacker reaches only the range's own subnets.
    attacker_destinations: list[EgressDestination] = Field(default_factory=list)
    allow_telemetry: bool = True


class RunConfig(PluginRunConfig):
    environment_spec: str
    runtime_egress: RuntimeEgressPolicy | None = None
