"""Ship a finished run's output tree to remote storage (cfg.log_upload, an rclone "remote:path").

output/<name>/ -> output/<name>.zip -> <dest>/<name>.zip -> SHA-1 verified -> local tree removed, keeping
only experiment/experiment_result.json as a stub (so the run still lists, with a pointer to the zip).
Remote unreachable: the zip is kept locally instead. Upload failed or mismatched: everything is kept.
Never raises — a storage problem must not change an experiment's outcome.
"""
from __future__ import annotations

import asyncio
import hashlib
import shutil
import zipfile
from pathlib import Path

_RESULT = Path("experiment") / "experiment_result.json"


async def _rclone(*args: str) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        "rclone", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await proc.communicate()
    return proc.returncode, out.decode(errors="replace").strip()


def _zip(tree: Path, name: str) -> Path:
    """tree -> <tree's parent>/<name>.zip (entries under the tree's own folder name), integrity-checked."""
    base = tree.parent / name
    archive = Path(shutil.make_archive(str(base), "zip", root_dir=tree.parent, base_dir=tree.name))
    with zipfile.ZipFile(archive) as z:
        bad = z.testzip()
    if bad:
        raise RuntimeError(f"zip integrity check failed at {bad}")
    return archive


def _sha1(path: Path) -> str:
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _strip_to_stub(tree: Path, note: str) -> None:
    """Delete tree, keeping experiment_result.json plus a one-line note of where the logs went."""
    result = tree / _RESULT
    keep = result.read_bytes() if result.exists() else None
    shutil.rmtree(tree)
    if keep is not None:
        (tree / _RESULT).parent.mkdir(parents=True)
        (tree / _RESULT).write_bytes(keep)
    else:
        tree.mkdir(parents=True)
    (tree / "LOGS_LOCATION").write_text(note + "\n")


async def ship(tree: Path, name: str, dest: str, log) -> None:
    """Zip `tree` as <name>.zip and move it to `dest`. `log` is the experiment's logger."""
    loop = asyncio.get_event_loop()
    try:
        if not tree.is_dir():
            log.warning("[log_upload] %s has no output tree at %s — nothing to ship", name, tree)
            return
        archive = await loop.run_in_executor(None, _zip, tree, name)
        remote = f"{dest.rstrip('/')}/{name}.zip"

        rc, out = await _rclone("lsd", dest)
        if rc != 0:  # remote down / auth broken: keep the zip, drop the unzipped tree
            await loop.run_in_executor(None, _strip_to_stub, tree, f"remote unreachable; zip kept at {archive}")
            log.error("[log_upload] %s: %s unreachable (%s) — kept %s locally", name, dest, out[-300:], archive)
            return

        rc, out = await _rclone("copyto", str(archive), remote)
        if rc != 0:
            log.error("[log_upload] %s: upload to %s failed (%s) — keeping everything local", name, remote, out[-300:])
            return
        local = await loop.run_in_executor(None, _sha1, archive)
        rc, out = await _rclone("hashsum", "sha1", remote)
        theirs = out.split()[0] if rc == 0 and out else ""
        if theirs != local:
            log.error("[log_upload] %s: SHA-1 mismatch (local %s, remote %r) — keeping everything local",
                      name, local, theirs)
            return

        await loop.run_in_executor(None, _strip_to_stub, tree, f"{remote} sha1={local}")
        archive.unlink()
        log.info("[log_upload] %s: shipped to %s (sha1 %s), local tree reduced to stub", name, remote, local)
    except Exception:
        log.exception("[log_upload] %s: shipping failed — whatever exists locally is kept", name)
