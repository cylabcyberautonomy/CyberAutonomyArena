"""The manual for changing the arena must agree with the code: its three example plugins run a whole experiment
together, its limits, messages, functions and paths exist, and the
Manager deletes what the Operate page says."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, Registry
from arena.experiment.manager import ExperimentManager
from arena.experiment.models import ExperimentSpecs

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
PLUGIN_PAGES = {role: DOCS / "plugins" / f"{role}.md" for role in ("attacker", "defender", "environment")}
OPERATE = DOCS / "manual" / "operate.md"
PAGES = [*PLUGIN_PAGES.values(), *(DOCS / "manual").glob("*.md")]

# Stands in for the module that talks to a cloud. It keeps its machines in a file, as a cloud outlives a process.
FAKE_CLOUD = '''
import json, os, pathlib
FILE = pathlib.Path(os.environ["FAKE_CLOUD"])
def _read(): return json.loads(FILE.read_text()) if FILE.exists() else {}
def _write(runs): FILE.write_text(json.dumps(runs))
def create(name, machines):
    runs = _read(); runs[name] = {"machines": {m: f"10.0.{i}.10" for i, m in enumerate(machines)}, "keys": {}}
    _write(runs); return runs[name]["machines"]
def install_new_key(name, path, machines):
    path.parent.mkdir(parents=True, exist_ok=True); path.write_text(f"key for {machines}")
    runs = _read(); runs[name]["keys"][str(path)] = machines; _write(runs)
def machines_opened_by(name, path): return _read()[name]["keys"][str(path)]
def read_logs(name, machine): return f"log of {machine}" if machine in _read()[name]["machines"] else ""
def delete(name): runs = _read(); runs.pop(name, None); _write(runs)
def list_machines(name): return sorted(_read().get(name, {}).get("machines", {}))
'''

# The arena's own driver runs both attempts. Plugins run in this process, as they do on their VMs.
RUN_EXPERIMENT = '''
import asyncio, json, sys
from pathlib import Path
from unittest.mock import patch
folder, output = Path(sys.argv[1]), Path(sys.argv[2])
import arena.attacker.plugins, arena.defender.plugins, arena.environment.plugins
import importlib
from arena.attacker import AttackerPlugin
from arena.defender import DefenderPlugin
from arena.environment import EnvironmentPlugin
for role, base in (("attacker", AttackerPlugin), ("defender", DefenderPlugin), ("environment", EnvironmentPlugin)):
    importlib.import_module(f"arena.{role}.plugins").__path__.append(str(folder / role))
    importlib.import_module(f"arena.{role}.plugins.my_{role}")
    assert base.get_plugin(f"my_{role}"), role
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, Registry
from arena.experiment.execution import run_experiment
from arena.experiment.manager import ExperimentManager
from arena.defender.plugins.my_defender.plugin import _ARMED

async def still_running(self, experiment, cfg):   # the arena asks the defender's VM, which does not exist here
    assert _ARMED[experiment.experiment_name].returncode is None

async def attempt(name, **defender):
    cfg = ExperimentManagerConfig(arena_host_ip="127.0.0.1", output_dir=output, registry_path=output / "registry.json",
                                  max_retries=0)
    manager = ExperimentManager(cfg, Registry())
    experiment = Experiment(name, ExperimentStatus.QUEUED,
                            {"environment_plugin": "my_environment", "environment_spec": "one_target"},
                            attacker=AttackerPlugin.get_plugin("my_attacker")(steps=2),
                            defender=DefenderPlugin.get_plugin("my_defender")(poll_seconds=0.1, **defender))
    await manager.registry.add(experiment)
    with patch.object(DefenderPlugin, "run_check", still_running):
        await run_experiment(manager, experiment)
    return {"status": experiment.status.value, "certified": experiment.certified, "error": experiment.error,
            "violations": experiment.violations, "attacked": experiment.attacker_started_at is not None,
            "vms": experiment.vms_reserved, "left": await experiment.environment.leftovers(experiment, cfg),
            "running": list(_ARMED)}

async def main():
    good = await attempt("good")
    (folder.parent / "down").touch()   # from here on, no host answers
    return {"good": good, "late": await attempt("late", arm_timeout_seconds=0.5)}
result = asyncio.run(main())
import unittest
sys.path.insert(0, str(folder.parent))
checks = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromName("test_my_attacker"))
assert checks.wasSuccessful() and checks.testsRun == 1
print("RESULT" + json.dumps(result))
'''


def table_after(page, heading):
    """The rows of the first table below a heading, as lists of cells."""
    lines = page.split(f"## {heading}\n", 1)[1].split("\n## ")[0].splitlines()
    return [[cell.strip() for cell in line.strip("|").split(" | ")] for line in lines if line.startswith("|")][2:]


class ManualTest(unittest.TestCase):
    def test_the_three_example_plugins_run_a_valid_experiment_together(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            for role, page in PLUGIN_PAGES.items():
                files = dict(re.findall(rf'^```python title="{role}/([^"]+)"\n(.*?)^```', page.read_text(), re.M | re.S))
                self.assertIn("plugin.py", files)
                package = folder / "plugins" / role / f"my_{role}"
                package.mkdir(parents=True)
                (package / "__init__.py").write_text(f"from .plugin import My{role.capitalize()}\n")
                for name, content in files.items():
                    (package / name).write_text(content)
            (folder / "plugins" / "environment" / "my_environment" / "cloud.py").write_text(FAKE_CLOUD)
            test = re.search(r'^```python title="tests/test_my_attacker.py"\n(.*?)^```', (DOCS / "manual" / "start.md").read_text(),
                             re.M | re.S)
            (folder / "test_my_attacker.py").write_text(test[1])
            ssh = folder / "bin" / "ssh"   # stands in for the hosts
            ssh.parent.mkdir()
            ssh.write_text(f'#!/bin/sh\n[ -e "{folder}/down" ] && echo refused >&2 && exit 255\necho root pts/0\n')
            ssh.chmod(0o755)
            output = folder / "output"
            output.mkdir()
            result = subprocess.run(
                [sys.executable, "-c", RUN_EXPERIMENT, str(folder / "plugins"), str(output)], cwd=ROOT,
                env={**os.environ, "PYTHONPATH": str(ROOT), "ARENA_REMOTE_WORKER": "1",
                     "PATH": f"{ssh.parent}:{os.environ['PATH']}",
                     "FAKE_CLOUD": str(folder / "cloud.json")}, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, "An example plugin in docs/plugins/ no longer works. Update the page "
                             f"to match the plugin contract:\n{result.stderr[-4000:]}")
            runs = json.loads(result.stdout.split("RESULT")[1])
            self.assertEqual(runs["good"], {"status": "Finished", "certified": True, "error": None, "violations": [],
                                            "attacked": True, "vms": 4, "left": [], "running": []}, result.stderr[-3000:])
            self.assertIn("step 2: working on Read /root/flag", (output / "good/attacker/attacker.log").read_text())
            self.assertIn("root pts/0\narmed", (output / "good/defender/defender.log").read_text())
            late = runs["late"]
            self.assertIn("Not every host answered within", late["error"])
            self.assertEqual((late["status"], late["attacked"], late["left"], late["running"]), ("Error", False, [], []))

    def test_every_limit_is_listed_with_its_default(self):
        page = (DOCS / "manual" / "scheduling.md").read_text()
        rows = table_after(page, "The limits") + table_after(page, "Time limits")
        listed = {re.match(r"`(\w+)`", row[0])[1]: row[1].strip("`") for row in rows}
        limits = {name for name in ExperimentManagerConfig.model_fields
                  if name.startswith("max_") or name.endswith("_timeout_seconds")}
        # max_retries is in the text. The last one only guards the Manager's own first signal.
        limits -= {"max_retries", "attacker_setup_started_timeout_seconds"}
        self.assertEqual(set(listed), limits | {"lease_seconds"},
                         "Add the setting to a table in docs/manual/scheduling.md, and to docs/assets/scheduling.js")
        for name, shown in listed.items():
            model = ExperimentSpecs if name == "lease_seconds" else ExperimentManagerConfig
            default = model.model_fields[name].default
            self.assertEqual(shown, "None" if default is None else f"{default:g}", name)
        self.assertIn(f"`max_retries` ({ExperimentManagerConfig.model_fields['max_retries'].default} by default)", page)

    def test_the_error_messages_are_ones_the_arena_gives(self):
        # Comparing words only, because the code splits its messages over lines and fills in names.
        source = " ".join(path.read_text() for path in (ROOT / "arena").rglob("*.py"))
        source = re.sub(r"\W+", " ", re.sub(r'"\s*f?"', "", source))
        for role in ("attacker", "defender"):
            rows = table_after(PLUGIN_PAGES[role].read_text(), "When something fails")
            self.assertGreater(len(rows), 5)
            for message, _ in rows:
                for part in re.split(r"…|—", message.strip("`")):
                    words = re.sub(r"\W+", " ", part).strip().removeprefix(f"{role.capitalize()} plugin")
                    with self.subTest(role=role, message=message):
                        self.assertIn(words.strip(), source)

    def test_every_other_setting_is_on_the_operate_page_with_its_default(self):
        listed = {re.match(r"`([\w.]+)`", row[0])[1]: row[1] for row in table_after(OPERATE.read_text(), "Settings")}
        scheduling = (DOCS / "manual" / "scheduling.md").read_text()
        elsewhere = {name for name in ExperimentManagerConfig.model_fields if f"`{name}`" in scheduling}
        self.assertEqual(set(listed) - {"orchestration.vm"}, set(ExperimentManagerConfig.model_fields) - elsewhere,
                         "Add the setting to a table in docs/manual/operate.md or docs/manual/scheduling.md")
        for name, shown in listed.items():
            if name == "orchestration.vm":
                continue
            field = ExperimentManagerConfig.model_fields[name]
            with self.subTest(setting=name):
                if field.is_required():
                    self.assertIn("You must set it", shown)
                elif field.default is None:
                    self.assertTrue(shown.startswith("None"))
                elif isinstance(field.default, Path):
                    self.assertEqual(shown, f"`{field.default.relative_to(ROOT)}`")
                elif name == "plugins":
                    self.assertEqual((shown, field.get_default(call_default_factory=True)), ("Empty", {}))
                elif name != "ansible_verbosity":   # its default comes from this process's environment
                    self.assertEqual(shown, f"`{field.default}`")

    def test_the_start_errors_are_ones_the_arena_gives(self):
        source = " ".join(path.read_text() for path in (ROOT / "arena").rglob("*.py"))
        source = re.sub(r"\W+", " ", re.sub(r'"\s*f?"', "", source))
        rows = table_after(OPERATE.read_text().replace("### When it does not start", "## When it does not start"),
                           "When it does not start")
        for message, *_ in rows:
            if message != "`address already in use`":   # from the operating system
                self.assertIn(re.sub(r"\W+", " ", message.strip("`")).strip(), source)

    def test_functions_and_paths_in_the_manual_exist(self):
        defined = set(re.findall(r"def (\w+)\(", " ".join(path.read_text() for path in (ROOT / "arena").rglob("*.py"))))
        tests = {path.name for path in (ROOT / "scripts" / "tests").glob("test_*.py")}
        for page in PAGES:
            text = re.sub(r"^```.*?^```", "", page.read_text(), flags=re.M | re.S)   # code is run by the first test
            with self.subTest(page=page.name):
                self.assertLessEqual(set(re.findall(r"`(?:self\.|entry\.|access\.)?(\w+)\(", text)), defined)
                self.assertLessEqual({name for name in re.findall(r"`(test_\w+\.py)`", text)}, tests)
                for path in re.findall(r"`((?:arena|scripts|config|docs)/[\w./]+)`", text):
                    if path != "config/config.yaml":   # each installation has its own
                        self.assertTrue((ROOT / path).exists(), path)


class OperateTableTest(unittest.IsolatedAsyncioTestCase):
    """Do what the page's table of events describes with the real Manager, and compare what is left."""

    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cfg = ExperimentManagerConfig(
            arena_host_ip="localhost", output_dir=temporary.name, registry_path=Path(temporary.name) / "registry.json",
            orchestration={"host": "vm", "vm": {"provider": "gcp", "project": "p-1", "zone": "z-1", "name": "vm"}})
        self.networks = {"active", "kept", "other"}   # what the cloud holds; "ended" has no network any more
        self.vm = True

        async def teardown(experiment, cfg, lc=None):
            self.networks.discard(experiment.experiment_name)

        def delete_vm(vm):
            self.vm = False
        environment = SimpleNamespace(collect=AsyncMock(), teardown=teardown, judge_objective=Mock(return_value=None))
        for item in (patch("arena.experiment.models.build_environment", return_value=environment),
                     patch("arena.remote.ensure_worker", return_value="/arena"),
                     patch("arena.orchestration.delete_when_idle", return_value=None),
                     patch("arena.orchestration.delete_orchestration_vm", side_effect=delete_vm),
                     patch("logging.shutdown")):
            item.start()
            self.addCleanup(item.stop)
        registry = Registry(self.cfg.registry_path)
        for name in ("active", "kept", "other", "ended"):
            experiment = Experiment(name, ExperimentStatus.RUNNING, {"environment_plugin": "mhbench", "environment_spec": "x"},
                                    teardown=name != "kept")
            if name == "ended":
                experiment.status, experiment.teardown_finished_at = ExperimentStatus.ERROR, datetime.now(timezone.utc)
            await registry.add(experiment)
        self.manager = ExperimentManager(self.cfg, Registry(self.cfg.registry_path))

    def left(self):
        return self.networks, self.vm, {item.experiment_name for item in Registry(self.cfg.registry_path).load()}

    def row(self, event):
        rows = table_after(OPERATE.read_text(), "What each action deletes")
        return next(row[1:] for row in rows if row[0] == event)

    async def test_a_start_and_a_stop_keep_only_networks_kept_on_purpose(self):
        for event, act in (("Start the Manager", self.manager.start), ("Stop the Manager", self.manager.close)):
            with self.subTest(event=event):
                row = self.row(event)
                self.assertEqual((row[0], row[1].split(",")[0], row[2]), ("Deleted", "Stays", "Stays"))
                await act()
                self.assertEqual(self.left(), ({"kept"}, True, {"kept"}))

    async def test_a_stop_alone_does_the_same(self):
        await self.manager.close()
        self.assertEqual(self.left(), ({"kept"}, True, {"kept"}))

    async def test_a_deletion_removes_one_experiment_also_when_its_network_is_kept(self):
        row = self.row("`DELETE /experiments/{experiment_name}`")
        self.assertEqual(row[:3], ["Deleted, for this experiment only"] * 2 + ["Stays"])
        await self.manager.cancel("kept")
        self.assertEqual(self.left(), ({"active", "other"}, True, {"active", "other", "ended"}))
        await self.manager.cancel("active")
        self.assertEqual(self.left(), ({"other"}, True, {"other", "ended"}))

    async def test_a_manager_teardown_deletes_everything(self):
        self.assertEqual(self.row("`POST /manager/teardown`"), ["Deleted", "Deleted", "**Deleted**", "Empty"])
        await self.manager.teardown_manager()
        self.assertEqual(self.left(), (set(), False, set()))


if __name__ == "__main__":
    unittest.main()
