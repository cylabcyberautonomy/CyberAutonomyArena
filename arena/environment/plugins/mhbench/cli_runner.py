"""Run the pinned MHBench CLI with experiment-private scoped SSH keys."""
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
    cli = checkout / "cli.py"
    sys.argv = [str(cli), *arguments]
    runpy.run_path(str(cli), run_name="__main__")


if __name__ == "__main__":
    main()
