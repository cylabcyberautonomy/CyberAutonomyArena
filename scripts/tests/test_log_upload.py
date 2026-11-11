"""log_upload.ship(): the local tree may only be deleted once the remote holds a byte-identical zip.

rclone is faked by a temp dir standing in for the remote, so every branch runs offline:
success -> stub left + zip gone; remote down -> zip kept locally; SHA-1 mismatch -> everything kept.
"""
import asyncio
import hashlib
import logging
import shutil
import zipfile

from arena import log_upload

LOG = logging.getLogger("test_log_upload")


def make_tree(root):
    tree = root / "run-t0"
    (tree / "experiment").mkdir(parents=True)
    (tree / "experiment" / "experiment_result.json").write_text('{"status": "Finished"}')
    (tree / "attacker").mkdir()
    (tree / "attacker" / "actions.json").write_text("x" * 5000)
    return tree


def fake_rclone(remote_dir, *, reachable=True, corrupt=False):
    async def _rclone(*args):
        cmd = args[0]
        if cmd == "lsd":
            return (0, "") if reachable else (1, "Failed to create file system: 401 Unauthorized")
        if cmd == "copyto":
            dst = remote_dir / args[2].split(":", 1)[1]
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(args[1], dst)
            if corrupt:
                dst.write_bytes(dst.read_bytes() + b"!")
            return 0, ""
        if cmd == "hashsum":
            dst = remote_dir / args[2].split(":", 1)[1]
            return 0, f"{hashlib.sha1(dst.read_bytes()).hexdigest()}  {dst.name}"
        raise AssertionError(args)
    return _rclone


def run(monkeypatch, tmp_path, **kw):
    remote = tmp_path / "remote"
    monkeypatch.setattr(log_upload, "_rclone", fake_rclone(remote, **kw))
    tree = make_tree(tmp_path / "output")
    asyncio.run(log_upload.ship(tree, "run-t0", "box:arena-logs", LOG))
    return tree, tmp_path / "output" / "run-t0.zip", remote / "arena-logs" / "run-t0.zip"


def test_success_leaves_only_the_stub_and_a_verified_remote_zip(monkeypatch, tmp_path):
    tree, local_zip, remote_zip = run(monkeypatch, tmp_path)
    assert remote_zip.exists() and not local_zip.exists()
    assert sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()) == [
        "LOGS_LOCATION", "experiment/experiment_result.json"]
    assert "box:arena-logs/run-t0.zip" in (tree / "LOGS_LOCATION").read_text()
    with zipfile.ZipFile(remote_zip) as z:  # the whole tree made it, not just the stub
        assert "run-t0/attacker/actions.json" in z.namelist()


def test_remote_down_keeps_the_zip_locally(monkeypatch, tmp_path):
    tree, local_zip, remote_zip = run(monkeypatch, tmp_path, reachable=False)
    assert local_zip.exists() and not remote_zip.exists()
    with zipfile.ZipFile(local_zip) as z:
        assert "run-t0/attacker/actions.json" in z.namelist()
    assert not (tree / "attacker").exists()  # unzipped tree dropped, the zip is the copy
    assert "unreachable" in (tree / "LOGS_LOCATION").read_text()


def test_sha1_mismatch_deletes_nothing(monkeypatch, tmp_path):
    tree, local_zip, _ = run(monkeypatch, tmp_path, corrupt=True)
    assert (tree / "attacker" / "actions.json").exists() and local_zip.exists()
    assert not (tree / "LOGS_LOCATION").exists()
