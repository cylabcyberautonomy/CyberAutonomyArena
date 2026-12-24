"""Run the checked-download commands in a real shell, with a fake curl instead of the network."""
import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from arena.tooling import install_uv, verified_download

CONTENT = b"the published file\n"


class VerifiedDownloadTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "bin").mkdir()

    def tool(self, name, text):
        path = self.root / "bin" / name
        path.write_text(f"#!/bin/sh\n{text}\n")
        path.chmod(0o755)

    def shell(self, command, served=CONTENT, machine="x86_64"):
        (self.root / "served").write_bytes(served)
        self.tool("curl", f'while [ $# -gt 0 ]; do [ "$1" = -o ] && cp {self.root}/served "$2"; shift; done')
        self.tool("uname", f"echo {machine}")
        environment = {"PATH": f"{self.root}/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.root)}
        return subprocess.run(["sh", "-c", command], cwd=self.root, env=environment, capture_output=True, text=True)

    def test_only_the_expected_file_is_used(self):
        download = verified_download("tool", {"x86_64": ("https://example.org/tool", hashlib.sha256(CONTENT).hexdigest())})
        # Also inside `if` or `&&`, where the shell ignores `set -e`.
        for use in (f"set -e; {download}; cp tool used", f"if {download} && cp tool used; then :; else exit 1; fi"):
            for served, machine, message in ((CONTENT, "x86_64", None), (b"changed", "x86_64", "does not have the pinned checksum"),
                                             (CONTENT, "riscv64", "No pinned download of tool for riscv64")):
                with self.subTest(use=use[:6], served=served, machine=machine):
                    (self.root / "used").unlink(missing_ok=True)
                    result = self.shell(use, served, machine)
                    self.assertEqual(result.returncode == 0, message is None, result.stderr)
                    self.assertEqual((self.root / "used").exists(), message is None)
                    self.assertIn(message or "", result.stderr)

    def test_a_changed_uv_is_never_installed(self):
        result = self.shell(f"set -e; {install_uv()}; echo continued", b"changed")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("continued", result.stdout)
        self.assertEqual(os.listdir(self.root / ".local/bin"), [])
        self.tool("uv", "exit 0")
        self.assertEqual(self.shell(f"set -e; {install_uv()}; echo continued", b"changed").stdout, "continued\n")


if __name__ == "__main__":
    unittest.main()
