from ....plugin_config import PluginRunConfig
from ....plugin_config import ExternalCodeSettings
from pydantic import BaseModel, Field
from ...config import EnvBackendConfig


class Settings(ExternalCodeSettings):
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

    def dependency_extras(self):
        from ....plugin_config import read_config_object
        name = self.config_destination()
        native = read_config_object(self.resolved_files()[name], name)
        return [*super().dependency_extras(), *(["gcp"] if native.get("backend") == "gcp" else [])]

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


class RunConfig(PluginRunConfig):
    environment_spec: str
