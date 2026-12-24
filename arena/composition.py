"""Hydra composition at submission time. This module never opens a VM connection."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re
from pathlib import Path
import tempfile
from threading import RLock
from urllib.parse import urlsplit

from hydra import compose, initialize_config_dir
from hydra.errors import HydraException
from omegaconf import OmegaConf
from omegaconf.errors import OmegaConfBaseException
from pydantic import BaseModel, ConfigDict, Field
import yaml

from .config import LeaseSeconds
from .plugin_config import ExternalCodeSettings, merge_config, normalize_arena_vars, read_config_object, serialize_config
from .plugin_experiments import load_experiment_config
from .secret_environment import credential_name, private_write, Redactor, redact_structure

_COMPOSITION_LOCK = RLock()
_ROLES = ("environment", "attacker", "defender")
_INTERNAL_SETTINGS = {"repository_files", "upstream_config", "config_files", "experiment_defaults",
                      "source_checkout", "backend"}


class HydraSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    config: Path
    overrides: list[str] = Field(default_factory=list)
    lease_seconds: LeaseSeconds = None   # belongs to the client, so an experiment file cannot set it


class HydraBatchSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    experiments: list[HydraSubmission] = Field(min_length=1)

    @classmethod
    def load(cls, path):
        """Resolve experiment paths relative to a JSON/YAML batch file."""
        path = Path(path).expanduser().resolve()
        try:
            batch = cls.model_validate(yaml.safe_load(path.read_text()))
        except (OSError, UnicodeError, yaml.YAMLError, ValueError):
            raise ValueError(f"Cannot read batch: {path}; expected an experiments list of config/overrides objects") from None
        for submission in batch.experiments:
            source = submission.config.expanduser()
            submission.config = source if source.is_absolute() else (path.parent / source).resolve()
        return batch


class HydraBatchFile(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    batch: Path


def registries():
    from .attacker import AttackerPlugin
    from .defender import DefenderPlugin
    from .environment import EnvironmentPlugin
    return dict(zip(_ROLES, (EnvironmentPlugin, AttackerPlugin, DefenderPlugin)))


def _source(path):
    try:
        document = yaml.safe_load(path.read_text())
    except (OSError, UnicodeError, yaml.YAMLError):
        raise ValueError(f"Cannot read experiment composition: {path}") from None
    if not isinstance(document, dict) or not isinstance(document.get("defaults"), list):
        raise ValueError("A Hydra experiment needs a mapping with a defaults list")
    if document.keys() - {"defaults", "experiment", *_ROLES}:
        raise ValueError("Experiment compositions accept defaults, experiment, environment, attacker, and defender")
    for role in _ROLES:
        node = document.get(role)
        if isinstance(node, dict):
            document[role] = normalize_arena_vars(node)
    return document


def _canonical_override(override):
    """Rename only the legacy role field path, preserving override values literally."""
    key, separator, value = override.partition("=")
    key = re.sub(r"^([+~]*(?:environment|attacker|defender))\.(?:adapter|arena)(?=\.|$)", r"\1.arena_vars", key)
    return key + separator + value


def _compose(document, directory, groups, overrides):
    """Private per-call config sources and serialized Hydra initialization avoid shared request state."""
    with _COMPOSITION_LOCK, tempfile.TemporaryDirectory(prefix="arena-compose-") as temporary:
        root = Path(temporary)
        for role, choices in groups.items():
            for name, node in choices.items():
                private_write(root / role / f"{name}.yaml", yaml.safe_dump(node, sort_keys=False).encode())
        source = {**document, "hydra": {"searchpath": [f"file://{directory}"]}}
        private_write(root / "submission.yaml", yaml.safe_dump(source, sort_keys=False).encode())
        try:
            with initialize_config_dir(version_base="1.3", config_dir=str(root)):
                result = compose(config_name="submission", overrides=overrides, return_hydra_config=True)
                if set(result) - {"hydra", "experiment", *_ROLES}:
                    raise ValueError("Unknown composed root namespace")
                choices = dict(result.hydra.runtime.choices)
                app = OmegaConf.masked_copy(result, ["experiment", *_ROLES])
                return app, choices
        except (HydraException, OmegaConfBaseException, ValueError):
            # Hydra errors can echo arbitrary credential-bearing override values.
            raise ValueError("Hydra composition failed; check defaults choices and override paths") from None


def _native_defaults(settings):
    files = settings.resolved_files()
    primary = settings.config_destination()
    if primary:
        return read_config_object(files[primary], primary), files, primary
    native = merge_config(settings.adapter_defaults, settings.experiment_defaults)
    return native, files, None


def _safe_preview(value, environments, settings):
    redactor = Redactor(value for role, values in environments.items() for key, value in values.items()
                        if key not in settings[role].public_environment)

    def remember(item):
        if isinstance(item, str):
            redactor.add([item])
        elif isinstance(item, dict):
            for nested in item.values():
                remember(nested)
        elif isinstance(item, list):
            for nested in item:
                remember(nested)

    def hide(item):
        if isinstance(item, dict):
            result = {}
            for key, nested in item.items():
                if credential_name(key):
                    remember(nested)
                    result[key] = "[REDACTED]"
                else:
                    result[key] = hide(nested)
            return result
        if isinstance(item, list):
            return [hide(value) for value in item]
        if isinstance(item, str) and "://" in item:
            try:
                if urlsplit(item).username or urlsplit(item).password:
                    remember(item)
            except ValueError:
                pass
        return item

    return redact_structure(hide(value), redactor)


@dataclass
class ComposedExperiment:
    specs: object
    settings: dict
    environments: dict
    tree: dict
    choices: dict

    def preview(self):
        from .experiment.guarantees import dry_run_notices
        return {"valid": True, "deployment_started": False,
                "notices": dry_run_notices(self.specs.attacker, self.specs.defender),
                "choices": self.choices, "config": _safe_preview(self.tree, self.environments, self.settings)}


def compose_experiment(submission: HydraSubmission, cfg) -> ComposedExperiment:
    """Select plugin groups, compose native defaults, validate, and freeze local inputs only."""
    path = submission.config.expanduser().resolve()
    document = _source(path)
    overrides = [_canonical_override(value) for value in submission.overrides]
    registry = registries()
    groups = {role: {name: {"plugin": name, "experiment_config": None, "setup": {}, "config": {}, "arena_vars": {}}
                     for name in base.registered_plugins()}
              for role, base in registry.items()}
    # Discover plugin and experiment-file selections before reading their local sources.
    selections = [item for item in overrides
                  if item.split("=", 1)[0].lstrip("+~") in
                  {*_ROLES, *(f"{role}.experiment_config" for role in _ROLES)}]
    discovery, choices = _compose(document, path.parent, groups, selections)
    bases = {}
    native_files = {}
    for role in _ROLES:
        name = choices.get(role)
        if name is None:
            if role != "defender":
                raise ValueError(f"The composition must select a {role} plugin in defaults")
            continue
        plugin_type = registry[role].get_plugin(name)
        if plugin_type is None:
            raise ValueError(f"Unknown {role} plugin choice")
        try:
            experiment_config = discovery[role].get("experiment_config")
        except OmegaConfBaseException:
            raise ValueError(f"{role}.experiment_config must be a literal config file path") from None
        settings = plugin_type.settings_type.load(cfg, standalone_config=experiment_config is not None)
        if experiment_config is not None:
            profile = load_experiment_config(path.parent, experiment_config)
            settings = settings.with_config(profile)
        native, files, primary = _native_defaults(settings)
        if experiment_config is not None and primary is None:
            native = profile["config"]
        setup = settings.model_dump(mode="json", exclude=_INTERNAL_SETTINGS)
        adapter = (merge_config(settings.adapter_defaults, settings.experiment_defaults) if primary else {})
        for alias in settings.runtime_config_paths:
            adapter.pop(alias, None)
        if hasattr(settings, "backend"):
            adapter["backend"] = settings.backend.model_dump(mode="json")
        groups[role][name] = {"plugin": name, "experiment_config": experiment_config,
                              "setup": setup, "config": native, "arena_vars": adapter}
        bases[role] = settings
        native_files[role] = (files, primary)

    final, final_choices = _compose(document, path.parent, groups, overrides)
    if any(final_choices.get(role) != choices.get(role) for role in _ROLES):
        raise ValueError("Plugin choices must be stable during composition")
    try:
        tree = OmegaConf.to_container(final, resolve=True, throw_on_missing=True)
    except OmegaConfBaseException:
        raise ValueError("The composition contains missing required values or unresolved interpolations") from None
    selected = {}
    actors = {}
    environments = {}
    if any(role in tree and role not in bases for role in _ROLES):
        raise ValueError("A role has configuration but no plugin selected in defaults")
    for role, base in bases.items():
        node = tree[role]
        if set(node) != {"plugin", "experiment_config", "setup", "config", "arena_vars"} or node["plugin"] != choices[role]:
            raise ValueError(f"{role}: use defaults to select a plugin; each group has experiment_config, setup, config, and arena_vars")
        if node["experiment_config"] != groups[role][choices[role]]["experiment_config"]:
            raise ValueError(f"{role}.experiment_config must be stable during composition")
        if not all(isinstance(node[key], dict) for key in ("setup", "config", "arena_vars")):
            raise ValueError(f"{role}: setup, config, and arena_vars must be objects")
        if set(node["setup"]) & _INTERNAL_SETTINGS:
            raise ValueError(f"{role}: native file contents and adapter options do not belong in setup")
        adapter = dict(node["arena_vars"])
        if set(adapter) & base.runtime_config_paths.keys():
            raise ValueError(f"{role}: override native config paths instead of duplicating aliases in arena_vars")
        values = {**base.model_dump(), **node["setup"]}
        if values.get("env_file") is not None:
            env_file = Path(values["env_file"]).expanduser()
            values["env_file"] = env_file if env_file.is_absolute() else path.parent / env_file
            node["setup"]["env_file"] = str(values["env_file"])
        if hasattr(base, "backend"):
            values["backend"] = adapter.pop("backend", {})
        files, primary = native_files[role]
        if primary:
            files = {**files, primary: serialize_config(node["config"], primary)}
        else:
            if adapter:
                raise ValueError(f"{role}: this adapter's generated runtime options belong under config")
            adapter = node["config"]
        values.update(config_files={}, upstream_config={}, repository_files=files)
        settings = type(base).model_validate(values)
        if ((settings.commit is not None or (isinstance(settings, ExternalCodeSettings)
                and (settings.requires_checkout or settings.repository or settings.checkout)))
                and not re.fullmatch(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", settings.commit or "")):
            raise ValueError(f"{role}.setup.commit must be a full pinned Git commit SHA")
        plugin_type = registry[role].get_plugin(choices[role])
        plugin, settings = settings.for_experiment(plugin_type, {"runtime": adapter}, choices[role])
        settings.validate_setup()
        environments[role] = settings.resolved_environment()
        selected[role] = settings
        actors[role] = plugin
        # Preview the actual mapped native output and derived adapter metadata.
        if primary:
            node["config"] = read_config_object(settings.resolved_files()[primary], primary)
        if hasattr(settings, "backend"):
            node["arena_vars"]["backend"] = settings.backend.model_dump(mode="json")
        # Environment values remain outside public configuration trees.
        node["setup"].pop("environment", None)

    from .experiment.models import ExperimentSpecs
    experiment = tree.get("experiment")
    if not isinstance(experiment, dict):
        raise ValueError("The composition needs an experiment object")
    if set(experiment) - {"experiment_name", "trial", "output_dir", "teardown", "overwrite", "priority"}:
        raise ValueError("Unknown experiment scheduling option")
    specs = ExperimentSpecs.model_validate({
        **experiment,
        "environment": {"environment_plugin": choices["environment"],
                        "environment_spec": actors["environment"].environment_spec},
        "attacker_plugin": choices["attacker"], "attacker_spec": {},
        "lease_seconds": submission.lease_seconds,
    })
    specs.attacker = actors["attacker"]
    specs.defender = actors.get("defender")
    specs.defender_plugin = choices.get("defender")
    specs._composed_settings = selected
    specs._composed_environments = environments
    specs._composition_source = {"config": str(path), "choices": {role: choices[role] for role in bases},
                                 "experiment_configs": {role: tree[role]["experiment_config"] for role in bases}}
    return ComposedExperiment(specs, selected, environments, tree,
                              {role: choices[role] for role in bases})


def compose_batch(submission: HydraBatchSubmission, cfg):
    """Freeze and validate every member before the caller may enqueue any of them."""
    results = []
    names = set()
    for index, item in enumerate(submission.experiments, 1):
        try:
            result = compose_experiment(item, cfg)
            name = result.specs.experiment_name
            if name in names:
                raise ValueError("Each experiment in a batch must have a unique experiment_name")
            if result.specs.overwrite:
                raise ValueError("Batch submission requires overwrite=false; replace existing experiments individually")
        except ValueError as error:
            raise ValueError(f"Batch experiment {index}: {error}") from None
        names.add(name)
        results.append(result)
    return results


def batch_preview(results):
    return {"valid": True, "deployment_started": False,
            "experiments": [result.preview() for result in results]}


def main():
    parser = argparse.ArgumentParser(description="Compose and validate an Arena experiment locally; never deploys")
    parser.add_argument("--arena-config", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path)
    source.add_argument("--batch", type=Path)
    parser.add_argument("--override", action="append", default=[])
    args = parser.parse_args()
    from .config import ExperimentManagerConfig
    try:
        cfg = ExperimentManagerConfig.load(args.arena_config)
        if args.batch:
            if args.override:
                raise ValueError("Put each batch member's overrides in the batch file")
            preview = batch_preview(compose_batch(HydraBatchSubmission.load(args.batch), cfg))
        else:
            preview = compose_experiment(HydraSubmission(config=args.config, overrides=args.override), cfg).preview()
    except ValueError as error:
        parser.exit(2, str(error) + "\n")
    print(json.dumps(preview, indent=2))


if __name__ == "__main__":
    main()
