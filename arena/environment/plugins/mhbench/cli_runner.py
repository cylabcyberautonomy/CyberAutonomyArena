"""Run the pinned MHBench CLI with experiment-private scoped SSH keys and opaque GCP names."""
import functools
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys


def scoped_keys(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    keys = []
    for name in ("attacker_key", "defender_key"):
        path = directory / name
        if not path.exists():
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-f", str(path), "-N", "", "-q",
                            "-C", f"arena-{name}"], check=True)
            path.chmod(0o600)
        keys.append(path)
    return tuple(keys)


RANGE_DETAILS_ENV = "ARENA_RANGE_DETAILS"
GCP_DESCRIPTION_LIMIT = 2048
GCP_NAME_LIMIT = 63


def range_id(experiment_name):
    """The name of an experiment's range in Google Cloud.

    A VM can read its network's name and its network tags from the metadata server, so they must not
    say which experiment it is in. The ID follows from the name, so teardown finds the same range.
    """
    return "r" + hashlib.sha256(experiment_name.encode()).hexdigest()[:12]


def vm_name(plain_name, experiment_name):
    """The name of a range's VM: its plain host name, shortened if needed, and the range ID."""
    suffix = f"-{range_id(experiment_name)}"
    return plain_name[:GCP_NAME_LIMIT - len(suffix)].rstrip("-") + suffix


def described(description, details):
    """A VPC description that also holds the experiment's details, next to any stamp already in it."""
    try:
        stamps = json.loads(description or "{}")
    except ValueError:
        stamps = None
    if not isinstance(stamps, dict):
        stamps = {"note": description}
    text = json.dumps({**stamps, "arena": details})
    if len(text) > GCP_DESCRIPTION_LIMIT:
        raise ValueError(f"The experiment's details take {len(text)} characters and a VPC description holds "
                         f"{GCP_DESCRIPTION_LIMIT}. Shorten the experiment name.")
    return text


def hide_experiment(backend_type, provisioning, details):
    """Name GCP resources by range ID, and describe the experiment only on its VPC.

    VM names end in the range ID too. MHBench calls every range's VMs by their plain host names, such as
    management-host, and deletes them by name, so ranges sharing a zone could delete each other's VMs.

    Only the backend sees the ID. MHBench still derives its planted data flags from the experiment
    name, so scoring them offline does not change.
    """
    if not all(callable(getattr(backend_type, name, None)) for name in ("__init__", "_net_name", "_inst", "get_console_output")):
        raise RuntimeError("MHBench's GCP backend interface changed; update the Arena adapter before running")
    create, console, plain_name = backend_type.__init__, backend_type.get_console_output, backend_type._inst

    @functools.wraps(create)
    def __init__(self, config, online_registry, project_name=None):
        create(self, config, online_registry, project_name=project_name)
        self._arena_experiment = project_name
        if not project_name:
            return
        previous = self._net_name()
        self._project_name = range_id(project_name)
        if self._net_name() == previous:
            raise RuntimeError("MHBench no longer names its VPC from _project_name; update the Arena adapter before running")
        delete = self._instances.delete

        def delete_own(*args, instance, **kwargs):
            """Delete a VM only if it is this range's: by its name, or else by the network it is in."""
            if not instance.endswith(f"-{range_id(project_name)}"):
                vm = self._instances.get(project=self._project, zone=self._zone, instance=instance)
                if not any((nic.network or "").endswith(f"/networks/{self._net_name()}") for nic in vm.network_interfaces):
                    raise RuntimeError(f"Kept VM {instance}: it is not in this experiment's network {self._net_name()}")
            return delete(*args, instance=instance, **kwargs)
        self._instances.delete = delete_own
        if provisioning:
            insert = self._networks.insert

            def insert_described(*args, network_resource, **kwargs):
                network_resource.description = described(network_resource.description,
                                                         {"experiment": project_name, **details})
                return insert(*args, network_resource=network_resource, **kwargs)
            self._networks.insert = insert_described
        else:
            existing = {network.name for network in self._networks.list(project=self._project)}
            if previous in existing and self._net_name() not in existing:
                self._project_name = project_name   # deployed before ranges had IDs

    @functools.wraps(plain_name)
    def _inst(self, name):
        if not self._arena_experiment:
            return plain_name(self, name)
        return vm_name(plain_name(self, name), self._arena_experiment)

    @functools.wraps(console)
    def get_console_output(self, host_full_name, *args, **kwargs):
        prefix = f"{self._arena_experiment}-"
        if self._arena_experiment and host_full_name.startswith(prefix):
            host_full_name = self._inst(host_full_name[len(prefix):])
        return console(self, host_full_name, *args, **kwargs)

    backend_type.__init__, backend_type.get_console_output, backend_type._inst = __init__, get_console_output, _inst


def adapt_gcp(checkout, provisioning=False, details=None):
    """Give MHBench's GCP backend this range's names. Anything that opens the backend must call this first,
    or it looks for resources under names that do not exist."""
    if (Path(checkout) / "src/deployment/backends/gcp_backend.py").exists():
        from src.deployment.backends.gcp_backend import GCPBackend
        hide_experiment(GCPBackend, provisioning, details or {})


def main():
    checkout, key_directory, *arguments = sys.argv[1:]
    checkout = Path(checkout).resolve()
    # Executing this file puts the adapter directory (which has config.py) on
    # sys.path. Remove it so it cannot override MHBench's config namespace package.
    adapter_directory = Path(__file__).resolve().parent
    sys.path[:] = [str(checkout), *(entry for entry in sys.path
                                  if Path(entry).resolve() != adapter_directory)]
    from src.deployment.ansible_runner import AnsibleRunner
    # The pinned upstream hardcodes <checkout>/keys. Adapt that one method in
    # this child process; leave the installed repository and its modules intact.
    if not callable(getattr(AnsibleRunner, "_issue_scoped_keys", None)):
        raise RuntimeError("MHBench's scoped-key interface changed; update the Arena adapter before running")
    AnsibleRunner._issue_scoped_keys = lambda self: scoped_keys(key_directory)
    adapt_gcp(checkout, "provision" in arguments, json.loads(os.environ.get(RANGE_DETAILS_ENV, "{}")))
    cli = checkout / "cli.py"
    sys.argv = [str(cli), *arguments]
    runpy.run_path(str(cli), run_name="__main__")


if __name__ == "__main__":
    main()
