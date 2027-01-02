"""Let only one Manager use a registry and an output folder at a time."""
import fcntl
import os
from pathlib import Path

from .errors import ManagerStateInUse


class StateLock:
    """Exclusive locks on a Manager's registry_path and output_dir.

    Two Managers with one registry delete each other's ranges. Two Managers with one output folder move or delete each
    other's results: each checks only its own registry before it replaces or archives a folder. The operating system
    releases the locks when the process ends, also after a crash. The lock files stay, because deleting one would let
    two Managers lock different files with the same name.
    """

    def __init__(self, cfg):
        registry, output = Path(cfg.registry_path), Path(cfg.output_dir)
        # A registry path that is a symbolic link is locked under both names: saving the registry replaces the link.
        registries = dict.fromkeys([registry.parent.resolve() / registry.name, registry.resolve()])
        self._paths = [("registry_path", path, path.with_name(path.name + ".lock")) for path in registries]
        self._paths.append(("output_dir", output.resolve(), output.resolve() / ".manager.lock"))
        self._streams = []

    def acquire(self) -> None:
        """Take every lock, or none and raise ManagerStateInUse. Does nothing when this object already holds them."""
        if self._streams:
            return
        try:
            for setting, path, lock_path in self._paths:
                self._streams.append(_lock(setting, path, lock_path))
        except BaseException:
            self.release()
            raise

    def release(self) -> None:
        while self._streams:
            self._streams.pop().close()


def _lock(setting: str, path: Path, lock_path: Path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    stream = open(lock_path, "a+")  # does not empty the file, which names the Manager that holds the lock
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stream.truncate(0)
        stream.write(str(os.getpid()))
        stream.flush()
    except BlockingIOError:
        stream.seek(0)
        pid = stream.read().strip()
        stream.close()
        raise ManagerStateInUse(
            f"Another Manager{f' (process {pid})' if pid else ''} is using {setting} {path}, so this one did not start. "
            "It deleted nothing. Two Managers with the same registry_path or output_dir would delete each other's "
            "experiments or results. Use the Manager that is running, or stop it and wait until its cleanup ends. To run "
            "a second Manager, copy config/config.yaml, give the copy its own registry_path and output_dir, set "
            "EXPERIMENT_MANAGER_CONFIG to the path of the copy, and start it on another port (uvicorn --port)"
        ) from None
    except OSError as error:
        stream.close()
        raise OSError(error.errno, f"Could not lock {setting} ({error.strerror}), so the Manager did not start: it could "
                      "not make sure that no other Manager uses it. Put it on a local disk that supports file locks",
                      str(lock_path)) from error
    except BaseException:
        stream.close()
        raise
    return stream
