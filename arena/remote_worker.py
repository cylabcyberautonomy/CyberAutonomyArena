"""VM-side environment calls and persistent attacker/defender lifecycles."""
from __future__ import annotations

import asyncio
from contextlib import redirect_stdout, contextmanager, nullcontext
import inspect
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tarfile
import time
import traceback
import tempfile

from .remote import encode
from . import range_limit, secret_environment as secrets


def execution_evidence(cfg, name, role):
    """Record which VM actually imported and executed this adapter, without credentials."""
    path = Path(cfg.output_dir) / name / role / "execution_host.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    secrets.private_write(path, json.dumps({
        "role": role, "hostname": socket.gethostname(), "pid": os.getpid(),
        "adapter_root": str(Path(__file__).resolve().parent.parent),
    }).encode())


def environment_operation_evidence(cfg, name, operation, state):
    """Record cloud lifecycle execution on this VM without request data or credentials."""
    path = Path(cfg.output_dir) / name / "orchestration" / "operations.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as stream:
        stream.write(json.dumps({"operation": operation, "state": state,
                                 "hostname": socket.gethostname(), "timestamp": time.time()}) + "\n")


@contextmanager
def repository_lease(payload):
    """Restore private inputs; serialize only adapters requiring fixed checkout paths."""
    import fcntl
    cfg = configuration(payload)
    if "role" in payload:
        from .attacker import AttackerPlugin
        from .defender import DefenderPlugin
        role = payload["role"]
        base = AttackerPlugin if role == "attacker" else DefenderPlugin
        values = payload["metadata"][role]["config"]
        plugin = base.get_plugin(values["type"]).model_validate(values)
    else:
        from .environment import EnvironmentPlugin
        plugin = EnvironmentPlugin.get_plugin(payload["plugin"]["type"]).model_validate(payload["plugin"])
    settings = plugin.settings_type.load(cfg)
    lease = nullcontext()
    if settings.requires_repository_lease:
        root = settings.directory()
        root.parent.mkdir(parents=True, exist_ok=True)
        lease = (root.parent / f".{root.name}.repository-use.lock").open("w")
    with lease as lock:
        if lock is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            secrets.cleanup()


def configuration(payload):
    from .config import ExperimentManagerConfig
    from .environment.config import EnvBackendConfig
    raw = dict(payload["config"])
    raw.pop("orchestration", None)
    legacy_backend = raw.pop("env_backend", None)
    raw["output_dir"] = payload["output_dir"]
    raw["registry_path"] = str(Path(payload["output_dir"]) / "registry.yaml")
    cfg = ExperimentManagerConfig.model_validate(raw)
    backend = {key: raw[key] for key in EnvBackendConfig.model_fields if key in raw}
    backend.update(legacy_backend or {})
    if backend:
        cfg._env_backend = EnvBackendConfig.model_validate(backend)
    return cfg


def experiment_from_metadata(metadata):
    from .experiment import Experiment
    return Experiment.from_metadata(metadata)


def install_plugin(plugin, cfg):
    settings = getattr(plugin, "settings_type", None)
    if settings is not None:
        settings.load(cfg).prepare()


ENVIRONMENT_OPERATIONS = {
    "resolve_spec", "list_specs", "capacity", "provision", "configure", "collect", "teardown",
    "attacker_spec", "defender_spec", "attacker_setup_access", "defender_setup_access", "host_inventory",
    "provides_defender_box", "program_ingress", "handle_env_request", "clean_slate", "seal",
    "attacker_destinations",
}


async def environment_call(payload):
    received = json.dumps(payload)   # the calls below replace values in payload
    from .environment import EnvironmentPlugin, DeployedEnvironment
    from .environment.env_requests import EnvActionRequest
    cfg = configuration(payload)
    plugin_type = EnvironmentPlugin.get_plugin(payload["plugin"]["type"])
    if plugin_type is None:
        raise ValueError("Unknown environment plugin")
    plugin = plugin_type.model_validate(payload["plugin"])
    selected = plugin.settings_type.load(cfg)
    if hasattr(selected, "backend"):
        cfg._env_backend = selected.backend
    await asyncio.to_thread(install_plugin, plugin, cfg)
    if cfg._env_backend is not None:
        os.environ["OS_CLOUD"] = cfg._env_backend.os_cloud
    operation = payload["operation"]
    if operation not in ENVIRONMENT_OPERATIONS:
        raise ValueError(f"Unsupported environment operation {operation!r}")
    arguments = payload.get("arguments") or {}
    if "deployed" in arguments and arguments["deployed"] is not None:
        arguments["deployed"] = DeployedEnvironment.model_validate(arguments["deployed"])
    if "request" in arguments:
        arguments["request"] = EnvActionRequest.model_validate(arguments["request"])
    arguments["cfg"] = cfg
    if payload.get("metadata"):
        experiment = experiment_from_metadata(payload["metadata"])
        experiment._bastion_ip = payload.get("bastion_ip")
        arguments["experiment"] = experiment
        execution_evidence(cfg, experiment.experiment_name, "orchestration")
    lock = None
    if "experiment" in arguments:
        # Provider operations for one experiment must settle before its teardown.
        import fcntl
        name = arguments["experiment"].experiment_name
        lock_path = Path(cfg.output_dir) / name / ".provider.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock = lock_path.open("w")
        fcntl.flock(lock, fcntl.LOCK_EX)
    directory = Path(payload["output_dir"]).parent
    if operation == "provision":
        range_limit.keep(directory, name, json.loads(received), cfg.max_range_hours)
    else:
        range_limit.ensure_watcher(directory)
    tracked = operation in {"provision", "configure", "collect", "teardown", "seal"} and "experiment" in arguments
    if tracked:
        environment_operation_evidence(cfg, name, operation, "started")
    try:
        result = getattr(plugin, operation)(**arguments)
        if inspect.isawaitable(result):
            result = await result
        if operation == "teardown":
            await confirm_torn_down(plugin, arguments["experiment"], cfg)
            range_limit.forget(directory, name)
        result = json.loads(json.dumps(result, default=encode))
        keys = {}
        entries = []
        if operation in ("attacker_setup_access", "defender_setup_access"):
            entries = result
        elif operation == "handle_env_request" and result.get("access"):
            entries = [result["access"]]
        for access in entries:
            path = access.get("ssh_key")
            if path:
                resolved = str(Path(path).expanduser().resolve())
                keys[resolved] = Path(resolved).read_text()
                access["ssh_key"] = resolved
                for field in ("ssh_common_args", "box_ssh_common_args"):
                    if access.get(field):
                        access[field] = access[field].replace(path, resolved)
        if "experiment" in arguments:
            secrets.sanitize_tree(Path(cfg.output_dir) / arguments["experiment"].experiment_name)
        if tracked:
            environment_operation_evidence(cfg, name, operation, "completed")
        return {"result": result, "keys": keys}
    except BaseException:
        if tracked:
            environment_operation_evidence(cfg, name, operation, "failed")
        raise
    finally:
        if lock is not None:
            lock.close()


async def confirm_torn_down(plugin, experiment, cfg, attempts=6, delay=10):
    """Raise unless the environment lists nothing left. Waits briefly, because clouds finish deletions late."""
    for attempt in range(attempts):
        if attempt:
            await asyncio.sleep(delay)
        remaining = await plugin.leftovers(experiment, cfg)
        if not remaining:
            return
    raise RuntimeError(f"Teardown finished but the cloud still has: {', '.join(remaining)}")


def status(directory, state, **values):
    if "error" in values:
        values["error"] = secrets.redactor.text(values["error"])
    path = directory / "status.json"
    temporary = directory / "status.next"
    temporary.write_text(json.dumps({"state": state, **values}))
    temporary.replace(path)


def unpack_archives(directory):
    """Replace each archive of logs with its files. Secrets are only looked for in text, so an archive is not sent on."""
    for archive in sorted(directory.glob("*.tar.gz")):
        with tarfile.open(archive) as content:
            content.extractall(directory / archive.name.removesuffix(".tar.gz"), filter="data")
        archive.unlink()


async def agent_run(payload, directory, problems):
    """Run one actor and return its exit code. Anything that fails after the run is added to problems."""
    from .attacker.env_spec import AttackerEnvSpec, AttackerSetupAccess
    from .defender.env_spec import DefenderEnvSpec, DefenderSetupAccess
    cfg = configuration(payload)
    role = payload["role"]
    experiment = experiment_from_metadata(payload["metadata"])
    plugin = getattr(experiment, role)
    execution_evidence(cfg, experiment.experiment_name, role)
    spec_cls = AttackerEnvSpec if role == "attacker" else DefenderEnvSpec
    access_cls = AttackerSetupAccess if role == "attacker" else DefenderSetupAccess
    spec = spec_cls.model_validate(payload["env_spec"])
    access = [access_cls.model_validate(item) for item in payload["access"]]
    setattr(experiment, f"_{role}_env_spec", spec)
    setattr(experiment, f"_{role}_access", access)
    experiment._bastion_ip = payload.get("bastion_ip")
    experiment._env_action_token = payload.get("env_action_token")
    experiment._env_action_box_port = payload.get("env_action_port")
    process = None
    try:
        installation = asyncio.create_task(asyncio.to_thread(install_plugin, plugin, cfg))
        try:
            await asyncio.shield(installation)
        except asyncio.CancelledError:
            await installation
            raise
        if role == "attacker":
            setup = asyncio.create_task(plugin.run_setup(experiment, cfg, experiment._bastion_ip, access))
        else:
            setup = asyncio.create_task(plugin.run_setup(experiment, cfg))
        try:
            prepared = await asyncio.shield(setup)
        except asyncio.CancelledError:
            await setup
            raise
        secrets.learn_artifact_secrets(Path(cfg.output_dir) / experiment.experiment_name / role)
        status(directory, "ready")
        while not (directory / "start").exists():
            await asyncio.sleep(0.5)
        config_path = Path(cfg.output_dir) / experiment.experiment_name / role / f"{role}_config.json"
        process = await plugin.run_start(experiment, prepared, config_path, cfg)
        setattr(experiment, "pid" if role == "attacker" else "defender_pid", process.pid)
        status(directory, "running", pid=process.pid)
        code = await process.wait()
        return code
    finally:
        try:
            try:
                await plugin.run_stop(experiment, cfg)
            except Exception as error:
                traceback.print_exc()
                problems.append(f"stopping the {role} failed: {error}")
            if process is not None:
                try:
                    await asyncio.wait_for(process.wait(), timeout=20)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
        finally:
            try:
                try:
                    output = Path(cfg.output_dir) / experiment.experiment_name / role
                    await plugin.run_collect_logs(experiment, cfg, output)
                    unpack_archives(output)
                except Exception as error:
                    traceback.print_exc()
                    problems.append(f"copying the {role}'s logs failed: {error}")
            finally:
                try:
                    await plugin.teardown(experiment.experiment_name, cfg)
                except Exception as error:
                    traceback.print_exc()
                    problems.append(f"the {role}'s own cleanup failed: {error}")


async def agent(payload, directory):
    if (directory / "stop").exists():
        secrets.cleanup()
        status(directory, "finished", returncode=143, artifacts_sanitized=True)
        return
    problems = []
    task = asyncio.create_task(agent_run(payload, directory, problems))
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, task.cancel)
    async def watch_stop():
        while not task.done():
            if (directory / "stop").exists():
                task.cancel()
                return
            await asyncio.sleep(0.5)
    watcher = asyncio.create_task(watch_stop())
    try:
        code = await task
        final = {"state": "finished", "returncode": code}
    except asyncio.CancelledError:
        final = {"state": "finished", "returncode": 143}
    except Exception as error:
        traceback.print_exc()
        final = {"state": "failed", "returncode": 1, "error": secrets.redactor.text(str(error))}
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        try:
            name = payload["metadata"]["experiment"]["name"]
            secrets.sanitize_tree(Path(payload["output_dir"]) / name / payload["role"])
            log = directory / "worker.log"
            if log.exists():
                secrets.sanitize_file(log)
            final["artifacts_sanitized"] = True
        except Exception:
            final = {"state": "failed", "returncode": 1, "error": "Artifact sanitization failed",
                     "artifacts_sanitized": False}
        finally:
            try:
                secrets.cleanup()
            except OSError:
                final.update(state="failed", returncode=1, error="Staged secret cleanup failed")
        if problems:
            final["problems"] = [secrets.redactor.text(problem) for problem in problems]
        status(directory, **final)


def monitor(directory):
    """Stream adapter output and preserve the upstream process exit code over SSH."""
    payload = json.loads((directory / "job.json").read_text())
    role = payload["role"]
    name = payload["metadata"]["experiment"]["name"]
    logs = [directory / "worker.log",
            Path(payload["output_dir"]) / name / role / f"{role}.log"]
    offsets = {}
    streams = {}
    context_loaded = False
    def stream_logs():
        nonlocal context_loaded
        context_loaded = secrets.load_redactor(directory) or context_loaded
        current = json.loads((directory / "status.json").read_text())
        if not context_loaded and not current.get("artifacts_sanitized"):
            return False
        for log in logs:
            if not log.exists():
                continue
            with log.open("rb") as stream:
                stream.seek(offsets.get(log, 0))
                data = stream.read()
                offsets[log] = stream.tell()
            stream = streams.setdefault(log, secrets.RedactedStream(secrets.redactor))
            sys.stdout.buffer.write(stream.feed(data))
        sys.stdout.buffer.flush()
        return True
    while True:
        available = stream_logs()
        state = json.loads((directory / "status.json").read_text())
        if state["state"] in ("finished", "failed"):
            if not available:
                raise RuntimeError("Secret-aware log sanitization did not complete")
            stream_logs()
            for stream in streams.values():
                sys.stdout.buffer.write(stream.feed(b"", final=True))
            sys.stdout.buffer.flush()
            return state.get("returncode", 1)
        if not worker_alive(directory):
            state = json.loads((directory / "status.json").read_text())
            if state["state"] not in ("finished", "failed"):
                raise RuntimeError(f"The {role}'s worker was killed while it was {state['state']}")
        time.sleep(1)


def worker_alive(directory):
    """False once the worker process is gone, for example killed for using too much memory."""
    pid = directory / "worker.pid"
    if not pid.exists():
        return True
    try:
        os.kill(int(pid.read_text()), 0)
    except ProcessLookupError:
        return False
    return True


def main():
    os.umask(0o077)
    os.environ["ARENA_REMOTE_WORKER"] = "1"
    mode, path = sys.argv[1:]
    path = Path(path)
    if mode == "monitor":
        raise SystemExit(monitor(path))
    payload = json.loads(path.read_text())
    if mode == "export":
        context = payload.get("context")
        if context:
            context = Path(context)
            secrets.load_redactor(context)
            state_file = context / "status.json"
            if not (context / "redaction.json").exists():
                state = json.loads(state_file.read_text())
                if not state.get("artifacts_sanitized"):
                    raise RuntimeError("Artifact sanitization has not completed")
        extras = [("worker.log", context / "worker.log")] if context else []
        secrets.export_artifacts(Path(payload["directory"]), sys.stdout.buffer, extras)
        return
    with repository_lease(payload):
        secrets.initialize(path.parent, payload)
        if mode == "environment":
            # Upstream diagnostics must never corrupt the JSON response.
            output_fd = os.dup(1)
            error_fd = os.dup(2)
            with tempfile.TemporaryFile() as diagnostics:
                os.dup2(diagnostics.fileno(), 1)
                os.dup2(diagnostics.fileno(), 2)
                try:
                    with redirect_stdout(sys.stderr):
                        answer = asyncio.run(environment_call(payload))
                except Exception as error:
                    traceback.print_exc(file=sys.stderr)
                    answer = {"error": secrets.redactor.text(str(error)), "error_type": type(error).__name__}
                finally:
                    sys.stdout.flush()
                    sys.stderr.flush()
                    os.dup2(output_fd, 1)
                    os.dup2(error_fd, 2)
                    os.close(output_fd)
                    os.close(error_fd)
                    secrets.cleanup()
                diagnostics.seek(0)
                stream = secrets.RedactedStream(secrets.redactor)
                while data := diagnostics.read(65536):
                    sys.stderr.buffer.write(stream.feed(data))
                sys.stderr.buffer.write(stream.feed(b"", final=True))
            print(json.dumps(answer, default=encode))
        elif mode == "agent":
            # Keep only the non-secret fields needed by the monitor after startup.
            secrets.private_write(path, json.dumps({
                "role": payload["role"], "output_dir": payload["output_dir"],
                "metadata": {"experiment": {"name": payload["metadata"]["experiment"]["name"]}},
            }).encode())
            asyncio.run(agent(payload, path.parent))
        else:
            raise ValueError(f"Unknown worker mode {mode!r}")


if __name__ == "__main__":
    try:
        main()
    finally:
        secrets.cleanup()
