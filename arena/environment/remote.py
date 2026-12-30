"""Environment adapter calls executed on the configured orchestration VM."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex

from ..remote import request, collect
from ..experiment_log import output_root
from .environment import DeployedEnvironment
from .lifecycle import EnvironmentSignal
from ..attacker.env_spec import AttackerEnvSpec, AttackerSetupAccess
from ..defender.env_spec import DefenderEnvSpec, DefenderSetupAccess
from .env_requests import EnvActionResult, EnvRequestUnsupported
from .config import EnvBackendConfig
from ..secret_environment import environment_files
from ..remote_agents import environment_snapshot_path


class RemoteEnvironment:
    def __init__(self, plugin):
        self.plugin = plugin
        self._experiment = None

    def bind_experiment(self, experiment):
        self._experiment = experiment

    def _call(self, operation, cfg, experiment=None, **arguments):
        host = cfg.orchestration
        if host is None:
            raise ValueError("Configure orchestration.host before running an environment")
        raw_config = cfg.model_dump(mode="json")
        config = {name: raw_config[name] for name in type(cfg).model_fields
                  if name not in ("plugins", "orchestration")}
        for name in EnvBackendConfig.model_fields:
            if name in raw_config:
                config[name] = raw_config[name]
        config["env_backend"] = raw_config.get("env_backend", {})
        settings = getattr(self.plugin, "settings_type", None)
        if settings is None:
            raise ValueError("Environment plugins must expose their config.Settings as settings_type")
        context = experiment or self._experiment
        snapshot_path = environment_snapshot_path(context.experiment_name, cfg, "environment") if context else None
        if snapshot_path and snapshot_path.is_file():
            snapshot = json.loads(snapshot_path.read_text())
            selected = settings.model_validate(snapshot["settings"])
            environment = snapshot["environment"]
            files = {name: base64.b64decode(content)
                     for name, content in snapshot.get("files", {}).items()}
        else:
            selected = settings.load(cfg)
            environment = selected.resolved_environment()
            from ..repository_inputs import source_files
            files = source_files(selected, environment)
        config["plugins"] = {selected.plugin_key: selected.model_dump(mode="json")}
        config["plugins"][selected.plugin_key].pop("repository_files", None)
        config["plugins"][selected.plugin_key].pop("upstream_config", None)
        # The transport stages this separately from the request's configuration metadata.
        config["plugins"][selected.plugin_key].update({"env_file": None, "environment": {}})
        payload = {
            "operation": operation, "plugin": self.plugin.model_dump(mode="json"),
            "output_dir": f"{host.directory}/output",
            "config": config,
            "metadata": experiment.metadata if experiment else None,
            "bastion_ip": getattr(experiment, "_bastion_ip", None),
            "arguments": arguments,
        }
        response = request(host, payload, environment, selected.public_environment, environment_files(cfg),
                           files=files)
        self._worker_root = response.get("_worker_root")
        if response.get("error"):
            error_type = {
                "EnvRequestUnsupported": EnvRequestUnsupported, "ValueError": ValueError,
            }.get(response.get("error_type"), RuntimeError)
            raise error_type(response["error"])
        key_map = {}
        for remote_path, content in response.get("keys", {}).items():
            digest = hashlib.sha256((host.host + remote_path).encode()).hexdigest()
            path = cfg.output_dir / ".remote-keys" / digest
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w") as stream:
                stream.write(content)
            key_map[remote_path] = str(path)
        result = response.get("result")
        if operation in ("attacker_setup_access", "defender_setup_access"):
            cls = AttackerSetupAccess if operation == "attacker_setup_access" else DefenderSetupAccess
            entries = []
            for entry in result:
                source_access = cls.model_validate(entry)
                source_ssh = source_access.ssh_base()
                # Preserve the environment's routing on the orchestration VM. Its SSH
                # client opens a stream to the assigned VM's own SSH listener.
                # The laptop then authenticates over that stream with the scoped key.
                router = shlex.join([*source_ssh[:-1], "-W",
                                     f"{source_access.host}:{source_access.port}", source_ssh[-1]])
                proxy = shlex.join([*host.ssh_base(), router]).replace("%", "%%")
                remote_key = entry.get("ssh_key")
                local_key = key_map.get(remote_key, remote_key)
                entry["ssh_key"] = local_key
                box_args = entry.get("box_ssh_common_args", "")
                if remote_key and local_key:
                    box_args = box_args.replace(remote_key, local_key)
                entry["box_ssh_common_args"] = box_args
                entry["ssh_common_args"] = shlex.join(["-o", f"ProxyCommand={proxy}"])
                entries.append(cls.model_validate(entry))
            return entries
        if operation == "attacker_spec":
            return AttackerEnvSpec.model_validate(result)
        if operation == "defender_spec":
            return DefenderEnvSpec.model_validate(result)
        if operation == "provision":
            return DeployedEnvironment.model_validate(result[0]), result[1]
        if operation == "handle_env_request":
            from ..remote_agents import read_record
            answer = EnvActionResult.model_validate(result)
            if answer.access and answer.access.ssh_key:
                original_key = answer.access.ssh_key
                local_key = key_map[original_key]
                record = read_record(experiment.experiment_name, cfg, "defender")
                answer.access.ssh_key = record["keys"][local_key]
                answer.access.ssh_common_args = answer.access.box_ssh_common_args.replace(
                    original_key, answer.access.ssh_key)
            return answer
        return result

    def resolve_spec(self, cfg):
        return self._call("resolve_spec", cfg)

    def list_specs(self, cfg):
        return self._call("list_specs", cfg)

    async def capacity(self, experiment, cfg):
        return await asyncio.to_thread(self._call, "capacity", cfg, experiment)

    async def _lifecycle_call(self, operation, cfg, experiment, lc, started, finished, **arguments):
        if lc:
            lc.emit(started)
        task = asyncio.create_task(asyncio.to_thread(self._call, operation, cfg, experiment, **arguments))
        try:
            result = await asyncio.shield(task)
        except asyncio.CancelledError:
            # Let an in-flight provider operation settle before the caller tears its resources down.
            await task
            raise
        except Exception as error:
            if lc:
                lc.emit(EnvironmentSignal.FAILED, str(error))
            raise
        if lc:
            lc.emit(finished)
        return result

    async def provision(self, experiment, c2c_url, cfg, lc=None):
        return await self._lifecycle_call(
            "provision", cfg, experiment, lc, EnvironmentSignal.DEPLOYING,
            EnvironmentSignal.DEPLOYED, c2c_url=c2c_url)

    async def configure(self, experiment, bastion_ip, c2c_url, cfg, lc=None):
        return await self._lifecycle_call(
            "configure", cfg, experiment, lc, EnvironmentSignal.CONFIGURING,
            EnvironmentSignal.CONFIGURED, bastion_ip=bastion_ip, c2c_url=c2c_url)

    async def teardown(self, experiment, cfg, lc=None):
        result = await self._lifecycle_call(
            "teardown", cfg, experiment, lc, EnvironmentSignal.TEARING_DOWN, EnvironmentSignal.TORN_DOWN)
        # The orchestration VM survives range teardown, so collect its final receipt afterward.
        from ..remote_agents import experiment_redaction_values
        await collect(cfg.orchestration,
                      f"{cfg.orchestration.directory}/output/{experiment.experiment_name}/orchestration",
                      output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "environment" / "orchestration",
                      self._worker_root,
                      redaction_values=experiment_redaction_values(experiment.experiment_name, cfg))
        return result

    async def collect(self, experiment, cfg):
        from ..remote_agents import experiment_redaction_values
        await asyncio.to_thread(self._call, "collect", cfg, experiment)
        await collect(cfg.orchestration,
                      f"{cfg.orchestration.directory}/output/{experiment.experiment_name}",
                      output_root(experiment.experiment_name, cfg) / experiment.experiment_name / "environment",
                      self._worker_root,
                      redaction_values=experiment_redaction_values(experiment.experiment_name, cfg))

    def judge_objective(self, experiment, collected):
        return self.plugin.judge_objective(experiment, collected)   # the files are already here

    def attacker_spec(self, deployed, cfg):
        return self._call("attacker_spec", cfg, deployed=deployed)

    def attacker_destinations(self, cfg):
        return self._call("attacker_destinations", cfg)

    async def seal(self, experiment, cfg):
        await asyncio.to_thread(self._call, "seal", cfg, experiment)

    def defender_spec(self, deployed, cfg):
        return self._call("defender_spec", cfg, deployed=deployed)

    def host_inventory(self, deployed, cfg):
        return self._call("host_inventory", cfg, deployed=deployed)

    def attacker_setup_access(self, deployed, bastion_ip, cfg):
        return self._call("attacker_setup_access", cfg, deployed=deployed, bastion_ip=bastion_ip)

    def defender_setup_access(self, deployed, bastion_ip, cfg):
        return self._call("defender_setup_access", cfg, deployed=deployed, bastion_ip=bastion_ip)

    def provides_defender_box(self, deployed, cfg):
        return self._call("provides_defender_box", cfg, deployed=deployed)

    def supports_dynamic_topology(self):
        return self.plugin.supports_dynamic_topology()

    async def program_ingress(self, experiment, bastion_ip, cfg, ingress):
        await asyncio.to_thread(self._call, "program_ingress", cfg, experiment,
                                bastion_ip=bastion_ip, ingress=ingress)

    async def handle_env_request(self, experiment, deployed, request, cfg):
        return await asyncio.to_thread(self._call, "handle_env_request", cfg, experiment,
                                       deployed=deployed, request=request)
