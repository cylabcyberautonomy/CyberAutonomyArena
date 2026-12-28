"""Translate settings from older arena config files into their current locations.

Every accepted legacy form is listed here and logs a warning naming its replacement.
Unknown keys pass through unchanged so ExperimentManagerConfig still rejects typos.
"""
import logging

logger = logging.getLogger(__name__)

# Accepted as top-level <plugin key>_dir and <plugin key>_python.
_CHECKOUT_PLUGINS = ("mhbench", "incalmo_strategy", "incalmo_llm", "sliver_llm", "llm_soc",
                     "deception", "prompt_injection", "velociraptor")
_BACKEND_FIELDS = ("cloud_backend", "os_cloud", "mhbench_config", "gcp_relay_ip", "gcp_flavor_cpu_cost")
# Documented in older READMEs but never read by the manager.
_IGNORED_FIELDS = {"max_concurrent_experiments": "max_active_experiments"}


def migrate(data):
    """Return (current settings, legacy environment-backend settings). Explicit current settings win."""
    data = dict(data)
    plugins = {key: dict(value) if isinstance(value, dict) else value
               for key, value in (data.get("plugins") or {}).items()}

    for key in _CHECKOUT_PLUGINS:
        for suffix, field in (("dir", "checkout"), ("python", "python")):
            name = f"{key}_{suffix}"
            value = data.pop(name, None)
            if value is None:
                continue
            section = plugins.setdefault(key, {})
            if not isinstance(section, dict):
                logger.warning("Ignoring legacy setting %s: plugins.%s selects a setup file", name, key)
                continue
            section.setdefault(field, value)
            logger.warning("Legacy setting %s is deprecated; set %s in the %s plugin's setup.yaml",
                           name, field, key)

    for key, section in plugins.items():
        if not isinstance(section, dict) or not {"config_file", "config_destination"} & section.keys():
            continue
        source = section.pop("config_file", None)
        destination = section.pop("config_destination", None) or (
            "config/config.yaml" if key == "mhbench" else "config/config.json")
        if source is not None:
            files = dict(section.get("config_files") or {})
            if destination in files:
                raise ValueError(f"plugins.{key}: config_file and config_files select the same destination")
            section["config_files"] = {**files, destination: source}
        logger.warning("plugins.%s.config_file is deprecated; use config_files or a complete plugin config", key)

    backend = {name: data.pop(name) for name in _BACKEND_FIELDS if name in data}
    backend = {name: value for name, value in backend.items() if value is not None}
    section = data.pop("env_backend", None)
    if section is not None:
        if not isinstance(section, dict):
            raise ValueError("env_backend must be a mapping")
        backend.update(section)
    if backend:
        logger.warning("Arena-level environment backend settings (%s) are deprecated; "
                       "use arena_vars.backend in the MHBench plugin config", ", ".join(sorted(backend)))

    for name, replacement in _IGNORED_FIELDS.items():
        if name in data:
            data.pop(name)
            logger.warning("Ignoring %s, which never had an effect; use %s", name, replacement)

    if plugins or "plugins" in data:
        data["plugins"] = plugins
    return data, backend
