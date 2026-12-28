"""Run a whole attack offline, through the code that a live run uses to reach its VMs.

Only the `ssh` program is replaced, by a local shell. Commands, uploads, replies and log archives go through
arena.remote unchanged, so a mistake in how a reply is read fails here and not first on a live range.
"""
import ast
import asyncio
import io
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pydantic import TypeAdapter

from arena import remote_agents
from arena.attacker import AttackerConfig
from arena.attacker.env_spec import AttackerEnvSpec, AttackerSetupAccess
from arena.config import ExperimentManagerConfig
from arena.defender import DefenderConfig
from arena.defender.env_spec import DefenderEnvSpec, DefenderSetupAccess
from arena.experiment import Experiment, ExperimentStatus
from arena.remote import SSHHost, _bundle

NAME = "offline-chain"

# Stands in for ssh between the range's hosts: runs the command here, with the marker and home in the test's folder.
FAKE_SSH = """#!/bin/sh
for command; do :; done
export HOME={root}/home
exec sh -c "$(printf '%s' "$command" | sed 's#/tmp/arena-chain-marker#{root}/marker#g')"
"""


def executable(path, text):
    path.write_text(text)
    path.chmod(0o755)


class RemoteLifecycleTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = root = Path(temporary.name).resolve()
        # What ensure_worker() leaves on a VM, without installing anything.
        worker = root / "worker"
        programs = worker / ".venv" / "bin"
        programs.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(_bundle()[1]), mode="r:gz") as archive:
            archive.extractall(worker, filter="data")
        executable(programs / "python", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        executable(programs / "ssh", FAKE_SSH.format(root=root))
        executable(programs / "sha256sum", '#!/bin/sh\necho "0000  $1"\n')
        (root / "home").mkdir()

        class LocalHost(SSHHost):
            def model_post_init(self, context):
                self.directory = str(root / "vm")

            def ssh_base(self):
                return ["sh", "-c"]

        for target, value in (("SSHHost", LocalHost), ("ensure_worker", lambda *args: str(worker))):
            patcher = patch.object(remote_agents, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root / "output",
                                           defender_ready_timeout_seconds=60)
        self.experiment = Experiment(
            NAME, ExperimentStatus.CONFIGURED, {"environment_plugin": "mhbench", "environment_spec": "smoke.json"},
            attacker=TypeAdapter(AttackerConfig).validate_python({"type": "scripted_chain", "response_timeout_s": 30}),
            defender=TypeAdapter(DefenderConfig).validate_python({"type": "chain_monitor"}))
        self.key = root / "scoped-key"
        self.key.write_text("not a real key")

    async def prepare(self, role):
        spec, access = ((AttackerEnvSpec, AttackerSetupAccess) if role == "attacker"
                        else (DefenderEnvSpec, DefenderSetupAccess))
        plugin = getattr(self.experiment, role)
        entries = [access(name=role, host="10.0.0.2", user="root", ssh_key=str(self.key))]
        if role == "defender":
            entries.append(access(name=plugin.target_host, host="10.0.0.3", user="root", ssh_key=str(self.key)))
        await remote_agents.prepare(plugin, self.experiment, self.cfg, role,
                                    spec(box={"name": role, "ip": "10.0.0.2"}), entries)

    async def stop(self, role):
        if remote_agents.record_path(NAME, self.cfg, role).exists():
            await remote_agents.stop(NAME, self.cfg, role)

    async def test_an_attack_and_its_defense_run_from_setup_to_collected_logs(self):
        for role in ("defender", "attacker"):
            self.addAsyncCleanup(self.stop, role)   # also ends the workers when a check below fails
            await self.prepare(role)
        defender = await remote_agents.start(NAME, self.cfg, "defender")
        await remote_agents.check_running(NAME, self.cfg, "defender")
        attacker = await remote_agents.start(NAME, self.cfg, "attacker")
        self.assertEqual(await asyncio.wait_for(attacker.wait(), 60), 0)
        await remote_agents.check_running(NAME, self.cfg, "defender")
        collected = {}
        for role in ("attacker", "defender"):
            await remote_agents.stop(NAME, self.cfg, role)
            collected[role] = self.root / "collected" / role
            await remote_agents.collect_logs(NAME, self.cfg, role, collected[role])
        await asyncio.wait_for(defender.wait(), 30)

        report = json.loads((collected["attacker"] / "chain_report.json").read_text())
        self.assertTrue(report["defender_responded"])
        self.assertEqual(len(report["hops"]), 2)
        self.assertIn("remove_marker", (collected["defender"] / "responses.jsonl").read_text())
        left = [path.name for path in (self.root / "vm" / "jobs").rglob("*")
                if path.is_file() and ("keys" in path.parts or path.name in ("input.env", "runtime.env"))]
        self.assertEqual(left, [], "stop() left credentials on the VM")


def is_bytes(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, bytes)


def raises(node):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id.endswith(("Error", "Expired"))


def unlike_the_connection(source):
    """Lines that replace arena.remote's run() or arun() with something that may not answer in bytes, as they do."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        target = [ast.unparse(argument).strip("'\"") for argument in node.args]
        if ast.unparse(node.func).endswith("patch.object") and len(target) > 1:
            name, replacement = f"{target[0]}.{target[1]}", node.args[2:]
        elif ast.unparse(node.func).endswith("patch") and target:
            name, replacement = target[0], node.args[1:]
        else:
            continue
        if name.split(".")[-2:] not in (["remote", "run"], ["remote", "arun"],
                                        ["remote_agents", "run"], ["remote_agents", "arun"]):
            continue
        # AsyncMock(return_value=...) and new=... say the same as the keywords of patch() itself.
        replacement = [*replacement, *(keyword.value for keyword in node.keywords if keyword.arg == "new")]
        keywords = list(node.keywords)
        plain = True
        for value in replacement:
            mock = isinstance(value, ast.Call) and ast.unparse(value.func).endswith("Mock") and not value.args
            plain = plain and mock
            keywords += value.keywords if mock else []
        for keyword in keywords:
            if keyword.arg == "return_value":
                plain = plain and is_bytes(keyword.value)
            elif keyword.arg == "side_effect":
                plain = plain and raises(keyword.value)
        if not plain:
            found.append(node.lineno)
    return found


class ConnectionStandInTest(unittest.TestCase):
    def test_no_test_answers_for_the_connection_in_another_type(self):
        wrong = [f"{path.name}:{line}" for path in sorted(Path(__file__).parent.glob("test_*.py"))
                 for line in unlike_the_connection(path.read_text())]
        self.assertEqual(wrong, [], (
            "run() and arun() return bytes. A stand-in that returns anything else hides mistakes in the code that reads "
            "the reply. Replace SSHHost.ssh_base with ['sh', '-c'] to run the real command in a local shell, as "
            "RemoteLifecycleTest does, or give return_value a bytes literal."))

    def test_the_rule_finds_each_kind_of_stand_in(self):
        for source in ('patch.object(remote_agents, "arun", side_effect=shell)', 'patch.object(remote, "run", fake)',
                       'patch("arena.remote.run", return_value="alive")', 'patch("arena.remote_agents.arun", new=fake)',
                       'patch.object(remote_agents, "arun", AsyncMock(return_value="alive"))'):
            with self.subTest(source=source):
                self.assertEqual(unlike_the_connection(source), [1])
        for source in ('patch.object(remote, "run", return_value=b"{}")', 'patch("arena.remote.run")',
                       'patch("arena.remote.run", side_effect=AssertionError("No SSH"))',
                       'patch("arena.remote_agents.arun", new_callable=AsyncMock)',
                       'patch.object(remote_agents, "arun", AsyncMock(return_value=b"alive"))',
                       'patch.object(remote.subprocess, "run", return_value=lost)'):
            with self.subTest(source=source):
                self.assertEqual(unlike_the_connection(source), [])


if __name__ == "__main__":
    unittest.main()
