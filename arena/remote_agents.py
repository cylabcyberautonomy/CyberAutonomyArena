"""Coordinate adapter lifecycles on the boxes assigned by the environment."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import shlex
import uuid

from .experiment_log import output_root
from .remote import ConnectionLost, SSHHost, arun, collect, encode, ensure_worker, worker_command, write
from .plugin_config import ExternalCodeSettings
from .secret_environment import env_bytes, private_write, environment_files


# What the attacker's VM calls its experiment. The attacker can read that VM's files, processes and
# logs, and a real name can say which attacker, model or defender is being tested.
ATTACKER_VM_NAME = "run"


def attacker_vm_metadata(metadata):
    """The experiment record for the attacker's VM: every field is blank except the few it needs."""
    visible = {group: dict.fromkeys(values) for group, values in metadata.items()}
    visible["experiment"].update(name=ATTACKER_VM_NAME, status=metadata["experiment"]["status"])
    visible["attacker"]["config"] = metadata["attacker"]["config"]
    return visible


RECONNECT_ATTEMPTS = 5
RECONNECT_SECONDS = 10


async def reconnecting(call, *arguments):
    """Run a remote step again when the connection drops. Only for steps that may run twice without harm."""
    for attempt in range(1, RECONNECT_ATTEMPTS + 1):
        try:
            return await call(*arguments)
        except ConnectionLost:
            if attempt == RECONNECT_ATTEMPTS:
                raise
            await asyncio.sleep(RECONNECT_SECONDS)


async def upload(host, path, content):
    await reconnecting(asyncio.to_thread, write, host, path, content)


def environment_snapshot_path(experiment_name, cfg, role):
    identifier = hashlib.sha256(experiment_name.encode()).hexdigest()
    return cfg.output_dir / ".credentials" / identifier / f"{role}.json"


def snapshot_environment(experiment_name, cfg, role, settings, values=None):
    from .repository_inputs import source_files
    environment = settings.resolved_environment() if values is None else values
    files = source_files(settings, environment)
    snapshot = {
        "environment": environment,
        "public_environment": sorted(settings.public_environment),
        "files": {name: base64.b64encode(content).decode("ascii") for name, content in files.items()},
        # These local-only fields preserve auditability of the captured inputs.
        # Remote job payloads deliberately strip them and use staged files instead.
        "repository_files": {name: content.decode("utf-8") for name, content in files.items()},
        "settings": settings.model_dump(mode="json"),
    }
    private_write(environment_snapshot_path(experiment_name, cfg, role),
                  json.dumps(snapshot).encode())


def cleanup_environment_snapshots(experiment_name, cfg, keep_environment=False):
    for role in ("attacker", "defender", "environment"):
        if role == "environment" and keep_environment:
            continue
        environment_snapshot_path(experiment_name, cfg, role).unlink(missing_ok=True)


def experiment_redaction_values(experiment_name, cfg):
    """Redact actor credentials from environment logs without forwarding them to that VM."""
    values = []
    for role in ("attacker", "defender", "environment"):
        path = environment_snapshot_path(experiment_name, cfg, role)
        if path.is_file():
            snapshot = json.loads(path.read_text())
            values.extend(value for key, value in snapshot["environment"].items()
                          if key not in snapshot["public_environment"])
            from .repository_inputs import redaction_values
            for content in snapshot.get("files", {}).values():
                values.extend(redaction_values(base64.b64decode(content)))
    return values


def record_path(experiment_name, cfg, role):
    return output_root(experiment_name, cfg) / experiment_name / role / "remote.json"


def read_record(experiment_name, cfg, role):
    return json.loads(record_path(experiment_name, cfg, role).read_text())


def assigned_access(spec, access):
    box = getattr(spec, "box", None)
    if box is None or not box.ip:
        raise ValueError("The environment must assign a box with an IP before plugin setup")
    matches = [entry for entry in (access or []) if str(entry.host) == str(box.ip)]
    if len(matches) != 1:
        raise ValueError(f"Expected one scoped access entry for assigned box {box.name} ({box.ip})")
    return matches[0]


def validate_installation(plugin, cfg):
    settings = plugin.settings_type.load(cfg)
    if (isinstance(settings, ExternalCodeSettings) and settings.requires_checkout
            and settings.checkout is None and not (settings.repository and settings.commit)):
        raise ValueError(
            f"Set plugins.{settings.plugin_key}.repository and commit, "
            "or checkout to an existing directory on the assigned VM")
    return settings


async def prepare(plugin, experiment, cfg, role, spec, access, bastion_ip=None):
    target = assigned_access(spec, access)
    local_directory = record_path(experiment.experiment_name, cfg, role).parent
    local_directory.mkdir(parents=True, exist_ok=True)
    host = SSHHost(**target.model_dump(), directory="/opt/arena", host_key_checking="accept-new",
                   known_hosts_file=str((local_directory / f"known_hosts.{uuid.uuid4().hex}").resolve()))
    root = await reconnecting(asyncio.to_thread, ensure_worker, host, False, environment_files(cfg))
    job = f"{host.directory}/jobs/{uuid.uuid4().hex}"
    remote_output = f"{job}/output"
    vm_name = ATTACKER_VM_NAME if role == "attacker" else experiment.experiment_name
    snapshot_path = environment_snapshot_path(experiment.experiment_name, cfg, role)
    if not snapshot_path.exists():
        selected_settings = validate_installation(plugin, cfg)
        snapshot_environment(experiment.experiment_name, cfg, role, selected_settings)
    snapshot = json.loads(snapshot_path.read_text())
    if snapshot_path.exists() and "settings" in snapshot:
        selected_settings = plugin.settings_type.model_validate(snapshot["settings"])
    # Persist ownership before staging any credential so partial preparation can clean up.
    key_map = {}
    path = record_path(experiment.experiment_name, cfg, role)
    record = {"host": host.model_dump(), "root": root, "job": job,
              "output": f"{remote_output}/{vm_name}/{role}", "keys": key_map}
    private_write(path, json.dumps(record).encode())
    try:
        for entry in access:
            key = entry.ssh_key
            if key and key not in key_map:
                key_path = f"{job}/keys/{hashlib.sha256(key.encode()).hexdigest()[:16]}"
                key_map[key] = key_path
                private_write(path, json.dumps(record).encode())
                await upload(host, key_path, Path(key).expanduser().read_bytes())
        translated = []
        for entry in access:
            item = entry.model_dump()
            item["ssh_key"] = key_map.get(item.get("ssh_key"))
            box_args = item.pop("box_ssh_common_args", "")
            for local_key, remote_key in key_map.items():
                box_args = box_args.replace(local_key, remote_key)
            item["ssh_common_args"] = box_args
            translated.append(item)
        config = cfg.model_dump(mode="json")
        # Orchestration/cloud credentials and other plugins' settings must stay outside agent boxes.
        config = {key: config[key] for key in (
            "arena_host_ip", "ansible_log_dir", "attacker_timeout_seconds",
            "defender_ready_timeout_seconds", "attacker_setup_started_timeout_seconds", "ansible_playbook",
        )}
        config["plugins"] = {selected_settings.plugin_key: cfg.plugins.get(selected_settings.plugin_key, {})}
        # Legacy settings were normalized by load(). Send their validated equivalents to the VM.
        config["plugins"][selected_settings.plugin_key] = selected_settings.model_dump(mode="json")
        config["plugins"][selected_settings.plugin_key].pop("repository_files", None)
        config["plugins"][selected_settings.plugin_key].pop("upstream_config", None)
        config["plugins"][selected_settings.plugin_key].update({
            "env_file": f"{job}/input.env", "environment": {},
            "config_files": {}, "staged_files": {},
            "public_environment": snapshot["public_environment"],
        })
        # Preserve only this role's runtime configuration, never the other role's configuration.
        metadata = json.loads(json.dumps(experiment.metadata, default=encode))
        if role == "attacker":
            metadata = attacker_vm_metadata(metadata)
        else:
            metadata["attacker"]["config"] = None
            metadata["attacker"]["pid"] = None
            metadata["defender"]["pid"] = None
            metadata["environment"]["deployed"] = None
        payload = {
            "role": role, "config": config, "metadata": metadata, "output_dir": remote_output,
            "env_spec": spec.model_dump(mode="json"), "access": translated,
            "bastion_ip": bastion_ip,
            "env_action_token": getattr(experiment, "_env_action_token", None) if role == "defender" else None,
            "env_action_port": getattr(experiment, "_env_action_box_port", None) if role == "defender" else None,
        }
        path = record_path(experiment.experiment_name, cfg, role)
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {"host": host.model_dump(), "root": root, "job": job,
                  "output": f"{remote_output}/{vm_name}/{role}", "keys": key_map,
                  "repository_inputs": []}
        private_write(path, json.dumps(record).encode())
        for index, (destination, encoded) in enumerate(snapshot.get("files", {}).items()):
            staged = f"{job}/repository-inputs/{index}"
            record["repository_inputs"].append(staged)
            private_write(path, json.dumps(record).encode())
            await upload(host, staged, base64.b64decode(encoded))
            config["plugins"][selected_settings.plugin_key]["staged_files"][destination] = staged
        await upload(host, f"{job}/input.env", env_bytes(snapshot["environment"]))
        await upload(host, f"{job}/job.json", json.dumps(payload, default=encode).encode())
        command = worker_command(root, "agent", f"{job}/job.json")
        launch = (f"cd {shlex.quote(root)} || exit 1; nohup {command} "
                  f"> {shlex.quote(job + '/worker.log')} 2>&1 < /dev/null & "
                  f"echo $! > {shlex.quote(job + '/worker.pid')}")
        # Keep the env-action forwarding connection alive through setup and execution.
        # The adapter's existing loopback endpoint now resolves back to Arena.
        port = payload["env_action_port"]
        if port:
            tunnel = await asyncio.create_subprocess_exec(
                *host.ssh_base()[:-1], "-N", "-o", "ExitOnForwardFailure=yes",
                "-R", f"127.0.0.1:{port}:127.0.0.1:{port}", host.ssh_base()[-1],
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
            )
            _tunnels[(experiment.experiment_name, role)] = tunnel
            await asyncio.sleep(0.2)
            if tunnel.returncode is not None:
                _, error = await tunnel.communicate()
                raise RuntimeError(f"Environment action tunnel failed: {error.decode()}")
        await arun(host, launch)   # not repeated: a second worker would run the same job
        await wait_state(record, {"ready"}, cfg.defender_ready_timeout_seconds)
    except BaseException:
        await stop(experiment.experiment_name, cfg, role)
        raise


STOP_TIMEOUT_SECONDS = 600
_tunnels: dict[tuple[str, str], asyncio.subprocess.Process] = {}


async def state(record):
    host = SSHHost.model_validate(record["host"])
    path = shlex.quote(record["job"] + "/status.json")
    pid = shlex.quote(record["job"] + "/worker.pid")
    # Read whether the worker lives before its status, so that one that finishes in between is not taken for killed.
    command = (f'if kill -0 "$(cat {pid})" 2>/dev/null; then echo alive; else echo gone; fi; '
               f"cat {path} 2>/dev/null || echo '{{}}'")
    alive, status = (await arun(host, command)).decode().strip().split("\n", 1)
    value = json.loads(status)
    if alive == "gone" and value.get("state") not in ("finished", "failed"):
        return {"state": "failed", "error": f"The VM worker was killed or exited while it was "
                                            f"{value.get('state', 'starting')}. See worker.log."}
    return value


async def check_running(experiment_name, cfg, role):
    """Raise unless the actor is running on its VM."""
    tunnel = _tunnels.get((experiment_name, role))
    if tunnel is not None and tunnel.returncode is not None:
        raise RuntimeError(f"the {role} lost its connection for changing the environment")
    record = read_record(experiment_name, cfg, role)
    try:
        value = await reconnecting(state, record)
    except Exception as error:  # noqa: BLE001
        raise RuntimeError(f"cannot confirm that the {role} is running: {error}") from error
    if value.get("state") != "running":
        detail = value.get("error") or f"exit code {value.get('returncode')}"
        raise RuntimeError(f"the {role} is not running ({value.get('state', 'starting')}, {detail})")


async def wait_state(record, expected, timeout):
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        value = await reconnecting(state, record)
        if value.get("state") in expected:
            return value
        if value.get("state") in ("failed", "finished"):
            raise RuntimeError(f"Remote plugin stopped before readiness: {value.get('error', value)}")
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError("Timed out preparing the plugin on its assigned VM")
        await asyncio.sleep(2)


async def start(experiment_name, cfg, role):
    record = read_record(experiment_name, cfg, role)
    host = SSHHost.model_validate(record["host"])
    await reconnecting(arun, host, f"touch {shlex.quote(record['job'] + '/start')}")
    # A fast experiment may already be finished when the state is observed.
    deadline = asyncio.get_running_loop().time() + 60
    while True:
        current = await reconnecting(state, record)
        if current.get("state") in ("running", "finished"):
            break
        if current.get("state") == "failed":
            raise RuntimeError(current.get("error", "Remote plugin failed"))
        if asyncio.get_running_loop().time() >= deadline:
            raise TimeoutError("Remote plugin did not acknowledge start")
        await asyncio.sleep(0.5)
    log_path = output_root(experiment_name, cfg) / experiment_name / role / f"{role}.log"
    with log_path.open("ab") as log:
        return await asyncio.create_subprocess_exec(
            *host.ssh_base(),
            f"cd {shlex.quote(record['root'])} && "
            + worker_command(record["root"], "monitor", record["job"]),
            stdout=log, stderr=asyncio.subprocess.STDOUT, start_new_session=True,
        )


async def stop(experiment_name, cfg, role):
    path = record_path(experiment_name, cfg, role)
    stopped = False
    record = None
    try:
        if path.exists():
            record = read_record(experiment_name, cfg, role)
            host = SSHHost.model_validate(record["host"])
            await reconnecting(arun, host, f"touch {shlex.quote(record['job'] + '/stop')}")
            # The worker also copies its logs and cleans up before it reports that it finished.
            deadline = asyncio.get_running_loop().time() + STOP_TIMEOUT_SECONDS
            while asyncio.get_running_loop().time() < deadline:
                current = await reconnecting(state, record)
                if current.get("state") in ("finished", "failed"):
                    stopped = True
                    break
                await asyncio.sleep(1)
            else:
                raise TimeoutError(f"The {role} did not stop within {STOP_TIMEOUT_SECONDS} seconds")
    finally:
        try:
            if stopped and record is not None:
                host = SSHHost.model_validate(record["host"])
                files = [record["job"] + "/" + name for name in ("input.env", "runtime.env", "redaction.json")]
                files += list(record.get("keys", {}).values())
                files += record.get("repository_inputs", [])
                await reconnecting(arun, host, "rm -f " + shlex.join(files))
        finally:
            tunnel = _tunnels.pop((experiment_name, role), None)
            if tunnel and tunnel.returncode is None:
                tunnel.terminate()
                await tunnel.wait()


async def collect_logs(experiment_name, cfg, role, destination):
    """Copy the actor's output off its VM. Raise if anything is missing or its worker reported a problem."""
    path = record_path(experiment_name, cfg, role)
    if not path.exists():
        return
    record = read_record(experiment_name, cfg, role)
    host = SSHHost.model_validate(record["host"])
    await reconnecting(collect, host, record["output"], destination, record["root"], record["job"],
                       experiment_redaction_values(experiment_name, cfg))
    final = await reconnecting(state, record)
    problems = list(final.get("problems", []))
    if final.get("state") != "finished":
        problems.append(final.get("error") or f"its worker is still {final.get('state', 'starting')}")
    problems += [f"{name} was not collected" for name in ("execution_host.json", f"{role}_config.json", "worker.log")
                 if not (Path(destination) / name).is_file()]
    if problems:
        raise RuntimeError(f"The {role}'s record is incomplete: " + "; ".join(problems))
