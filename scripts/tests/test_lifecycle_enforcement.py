"""Break each lifecycle rule once and check that the arena refuses it. The rules themselves live in the code:
arena/plugin_contract.py, arena/experiment/guarantees.py, the plugin bases, the VM worker and the MHBench plugin.
Rules that need a whole run are in test_experiment_orchestration.py.
"""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from arena import plugin_leftovers, remote_agents, remote_worker
from arena.attacker import AttackerPlugin
from arena.attacker.env_spec import AttackerSetupAccess
from arena.attacker.lifecycle import AttackerLifecycle, AttackerLifecycleError, AttackerSignal
from arena.attacker.plugins.base import PreparedAttacker
from arena.attacker.plugins.incalmo_llm import c2 as incalmo_llm_c2
from arena.attacker.plugins.incalmo_strategy import c2 as incalmo_strategy_c2
from arena.attacker.plugins.sliver import sliver_c2
from arena.defender import DefenderPlugin
from arena.defender.lifecycle import DefenderLifecycle, DefenderLifecycleError, DefenderSignal
from arena.defender.plugins.base import PreparedDefender
from arena.environment import EnvironmentPlugin
from arena.environment.plugins.mhbench import collect, deployer, leftovers, rotate
from arena.environment.plugins.mhbench.plugin import MHBenchEnvironment

TOPOLOGY = {"networks": [{"subnets": [
    {"name": "attacker_subnet", "hosts": [{"name": "kali", "vm_type": "kali_running", "ip_address": "10.0.0.5"}]},
    {"name": "defender_subnet", "hosts": [{"name": "box", "vm_type": "ubuntu", "ip_address": "10.0.9.9"}]},
    {"name": "web", "hosts": [{"name": "web0", "vm_type": "webserver", "ip_address": "10.0.1.1"}]}]}]}


def hooks(base, *leave_out, **replace):
    """Every step a plugin must write, doing nothing."""
    names = ["build_config", "ui_schema", "setup", "run", "teardown", "collect_logs", "acts_on_range"]
    names += ["box_ingress"] if base is DefenderPlugin else []
    members = {}
    for name in names:
        original = getattr(base, name)
        if asyncio.iscoroutinefunction(original):
            async def step(self, *args, **kwargs):
                return None
        else:
            def step(self, *args, **kwargs):
                return {}
        members[name] = step
    return {name: member for name, member in {**members, **replace}.items() if name not in leave_out}


class PluginContractTest(unittest.TestCase):
    def define(self, base, members):
        """Define a plugin and select it, as an experiment would."""
        with patch.dict(base._registry), patch.dict(base._refused), patch("arena.plugin_contract.logger"):
            others = base.registered_plugins()
            type("Example", (base,), members, config_type="enforcement_example")
            # Whatever happens to this plugin, the others stay available.
            self.assertEqual({**base.registered_plugins(), **others}, base.registered_plugins())
            return base.get_plugin("enforcement_example")

    def test_a_plugin_with_every_step_is_accepted(self):
        for base in (AttackerPlugin, DefenderPlugin):
            self.assertIsNotNone(self.define(base, hooks(base)))

    def test_no_shipped_plugin_is_refused(self):
        for base in (AttackerPlugin, DefenderPlugin, EnvironmentPlugin):
            self.assertEqual(base.refused_plugins(), {})

    def test_a_missing_step_refuses_that_plugin_and_no_other(self):
        for base in (AttackerPlugin, DefenderPlugin):
            for name in hooks(base):
                with self.subTest(base=base.__name__, missing=name), self.assertRaisesRegex(ValueError, name):
                    self.define(base, hooks(base, name))
        with self.assertRaisesRegex(ValueError, "leftovers"):
            self.define(EnvironmentPlugin, {})

    def test_the_refusal_says_what_the_missing_step_is_for(self):
        with self.assertRaisesRegex(ValueError, r"must implement acts_on_range\(\) \(Return True when .* False for a dry run"):
            self.define(DefenderPlugin, hooks(DefenderPlugin, "acts_on_range"))

    def test_framework_methods_cannot_be_replaced(self):
        async def run_setup(self, *args, **kwargs):
            return None
        for base in (AttackerPlugin, DefenderPlugin):
            with self.subTest(base=base.__name__), self.assertRaisesRegex(ValueError, "must not override run_setup"):
                self.define(base, hooks(base, run_setup=run_setup))

    def test_shifted_arguments_and_wrong_async_are_refused(self):
        async def shifted(self, experiment, cfg, access=None, bastion_ip=None):
            return None
        with self.assertRaisesRegex(ValueError, "setup\\(\\) must take \\(self, experiment, cfg, bastion_ip, access\\)"):
            self.define(DefenderPlugin, hooks(DefenderPlugin, setup=shifted))
        with self.assertRaisesRegex(ValueError, "setup\\(\\) must be async"):
            self.define(DefenderPlugin, hooks(DefenderPlugin, setup=lambda self, *args, **kwargs: None))


class ActorLifecycleTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_stage_cannot_be_reported_before_the_one_it_needs(self):
        for lifecycle, signal, error in ((AttackerLifecycle, AttackerSignal, AttackerLifecycleError),
                                         (DefenderLifecycle, DefenderSignal, DefenderLifecycleError)):
            for early in (signal.READY, signal.RUNNING):
                with self.subTest(signal=early), self.assertRaises(error):
                    await lifecycle().emit(early)
            failed = lifecycle()
            await failed.emit(signal.SETUP_STARTED)
            await failed.emit(signal.FAILED)
            with self.assertRaises(error):
                await failed.emit(signal.READY)

    async def test_setup_must_hand_over_what_it_prepared(self):
        for base, prepared, role in ((AttackerPlugin, PreparedAttacker, "attacker"),
                                     (DefenderPlugin, PreparedDefender, "defender")):
            with patch.dict(base._registry):
                cls = type("Example", (base,), hooks(base), config_type="enforcement_example")
            lifecycle = {"attacker": AttackerLifecycle, "defender": DefenderLifecycle}[role]()
            experiment = SimpleNamespace(experiment_name="run", _defender_access=[], _bastion_ip=None,
                                         **{f"_{role}_lifecycle": lifecycle})
            arguments = (experiment, None) if role == "defender" else (experiment, None, None, [])
            with self.subTest(role=role), patch.object(cls.run_setup.__globals__["remote_agents"], "prepare", AsyncMock()), \
                 patch.dict(cls.run_setup.__globals__, in_worker=lambda: True):
                with self.assertRaisesRegex(TypeError, prepared.__name__):
                    await cls(type="enforcement_example").run_setup(*arguments)
            self.assertEqual(lifecycle.status.value, "Failed")

    async def test_a_defender_that_was_never_armed_cannot_start(self):
        for name in ("canary", "llm_soc", "llm_soc_box", "deception", "prompt_injection", "velociraptor"):
            cls = DefenderPlugin.get_plugin(name)
            with self.subTest(plugin=name), patch("asyncio.create_subprocess_exec", AsyncMock()) as launch, \
                 patch("subprocess.Popen") as popen:
                with self.assertRaises(RuntimeError):
                    await cls.start(Mock(spec=cls), None, Path("none.json"), "never-armed", None)
                launch.assert_not_awaited()
                popen.assert_not_called()

    async def test_attacker_steps_on_the_foothold_report_their_failure(self):
        failed = SimpleNamespace(returncode=2, communicate=AsyncMock(return_value=(b"", b"tar: no such directory")))
        access = SimpleNamespace(ssh_base=lambda: ["ssh", "foothold"])
        experiment = SimpleNamespace(experiment_name="run", pid=None)
        for name in ("cai_llm", "cairn", "openshell", "terminus_llm"):
            cls = AttackerPlugin.get_plugin(name)
            with self.subTest(plugin=name), TemporaryDirectory() as directory, \
                 patch("asyncio.create_subprocess_exec", AsyncMock(return_value=failed)):
                plugin = cls.model_construct(type=name)
                with self.assertRaisesRegex(RuntimeError, "could not copy.*no such directory"):
                    await plugin.collect_logs(experiment, None, Path(directory), access)
                with self.assertRaisesRegex(RuntimeError, "could not stop"):
                    await plugin.stop(experiment, None, access)

    def test_the_stop_command_does_not_match_its_own_shell(self):
        source = Path(__file__).resolve().parents[2] / "arena/attacker/plugins"
        for name in ("cai", "cairn", "openshell", "terminus"):
            text = (source / name / "plugin.py").read_text()
            pattern = text.split("pkill -f '")[1].split("'")[0]
            with self.subTest(plugin=name):
                self.assertEqual(subprocess.run(["grep", "-cE", pattern], input=f"sh -c \"pkill -f '{pattern}'\"",
                                                text=True, capture_output=True).stdout.strip(), "0")
                self.assertEqual(subprocess.run(["grep", "-cE", pattern], input=f"python3 {name}_runner.py",
                                                text=True, capture_output=True).stdout.strip(), "1")


class WorkerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cfg = SimpleNamespace(output_dir=self.root / "output")
        record = remote_agents.record_path("run", self.cfg, "defender")
        record.parent.mkdir(parents=True)
        record.write_text(json.dumps({"host": {"host": "box"}, "job": str(self.root), "root": "/r", "output": "/o"}))

    async def local_state(self):
        """state() with its real command, run by a local shell in place of SSH."""
        async def shell(host, command):
            return subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout
        with patch.object(remote_agents, "arun", side_effect=shell):
            return await remote_agents.state({"host": {"host": "box"}, "job": str(self.root)})

    async def test_a_killed_worker_is_not_reported_as_running(self):
        (self.root / "status.json").write_text('{"state": "running"}')
        (self.root / "worker.pid").write_text(str(os.getpid()))
        self.assertEqual((await self.local_state())["state"], "running")
        ended = subprocess.Popen(["true"])
        ended.wait()
        (self.root / "worker.pid").write_text(str(ended.pid))
        self.assertEqual((await self.local_state())["state"], "failed")
        (self.root / "job.json").write_text(json.dumps({
            "role": "defender", "output_dir": str(self.root), "metadata": {"experiment": {"name": "run"}}}))
        with patch.object(remote_worker.secrets, "load_redactor", return_value=True), \
             self.assertRaisesRegex(RuntimeError, "worker was killed while it was running"):
            remote_worker.monitor(self.root)
        (self.root / "status.json").write_text('{"state": "finished", "returncode": 0}')
        self.assertEqual((await self.local_state())["state"], "finished")

    async def test_only_a_running_defender_passes_the_check(self):
        with patch.object(remote_agents, "state", AsyncMock(return_value={"state": "running"})):
            await remote_agents.check_running("run", self.cfg, "defender")
        for value in ({"state": "ready"}, {"state": "finished", "returncode": 0}, {"state": "failed", "error": "x"}):
            with self.subTest(value=value), patch.object(remote_agents, "state", AsyncMock(return_value=value)), \
                 self.assertRaisesRegex(RuntimeError, "defender is not running"):
                await remote_agents.check_running("run", self.cfg, "defender")

    async def test_one_dropped_connection_is_retried_and_a_lasting_one_is_reported(self):
        once = AsyncMock(side_effect=[RuntimeError("ssh"), {"state": "running"}])
        with patch.object(remote_agents, "state", once):
            await remote_agents.check_running("run", self.cfg, "defender", delay=0)
        with patch.object(remote_agents, "state", AsyncMock(side_effect=RuntimeError("ssh"))), \
             self.assertRaisesRegex(RuntimeError, "cannot confirm"):
            await remote_agents.check_running("run", self.cfg, "defender", delay=0)

    async def test_an_incomplete_record_is_reported(self):
        destination = self.root / "collected"
        destination.mkdir()
        files = ("execution_host.json", "defender_config.json", "worker.log")
        for name in files:
            (destination / name).write_text("x")

        async def collect_with(state):
            with patch.object(remote_agents, "collect", AsyncMock()), \
                 patch.object(remote_agents, "state", AsyncMock(return_value=state)):
                await remote_agents.collect_logs("run", self.cfg, "defender", destination)

        await collect_with({"state": "finished"})
        with self.assertRaisesRegex(RuntimeError, "copying the defender's logs failed"):
            await collect_with({"state": "finished", "problems": ["copying the defender's logs failed: x"]})
        with self.assertRaisesRegex(RuntimeError, "still running"):
            await collect_with({"state": "running"})
        (destination / "worker.log").unlink()
        with self.assertRaisesRegex(RuntimeError, "worker.log was not collected"):
            await collect_with({"state": "finished"})

    async def test_failures_after_the_run_reach_the_worker_status(self):
        async def run(payload, directory, problems):
            problems.append("stopping the attacker failed: x")
            return 0
        payload = {"role": "attacker", "output_dir": str(self.root), "metadata": {"experiment": {"name": "run"}}}
        with patch.object(remote_worker, "agent_run", side_effect=run), \
             patch.object(remote_worker.secrets, "sanitize_tree"):
            await remote_worker.agent(payload, self.root)
        self.assertEqual(json.loads((self.root / "status.json").read_text())["problems"],
                         ["stopping the attacker failed: x"])

    async def test_teardown_is_only_done_when_the_cloud_lists_nothing(self):
        late = SimpleNamespace(leftovers=AsyncMock(side_effect=[["machine run-web0"], []]))
        await remote_worker.confirm_torn_down(late, None, None, delay=0)
        stuck = SimpleNamespace(leftovers=AsyncMock(return_value=["machine run-web0"]))
        with self.assertRaisesRegex(RuntimeError, "still has: machine run-web0"):
            await remote_worker.confirm_torn_down(stuck, None, None, delay=0)


class MHBenchTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.topology = self.root / "topology.json"
        self.topology.write_text(json.dumps(TOPOLOGY))
        self.cfg = SimpleNamespace(output_dir=self.root)
        self.experiment = SimpleNamespace(experiment_name="run", environment_spec="topology.json", _bastion_ip=None)

    def verify(self, opens, stderr="Permission denied (publickey)."):
        """Run the key check against pretend machines. opens(key, host) says whether a login succeeds."""
        def ssh(command, **kwargs):
            key, host = Path(command[command.index("-i") + 1]).name, command[-2].removeprefix("root@")
            allowed = opens(key, host)
            return SimpleNamespace(returncode=0 if allowed else 255, stderr="" if allowed else stderr)
        with patch.object(deployer, "resolve_topology_path", return_value=self.topology), \
             patch.object(deployer, "issue_scoped_keys", return_value=("attacker_key", "defender_key")), \
             patch.object(deployer, "_mhbench_ssh_key", return_value="management_key"), \
             patch.object(deployer.subprocess, "run", side_effect=ssh), patch.object(deployer.time, "sleep"), \
             patch.object(deployer, "log"):
            deployer.verify_scoped_keys("run", "topology.json", "bastion", self.cfg)

    def test_each_key_must_open_exactly_its_own_machines(self):
        correct = {("attacker_key", "10.0.0.5"), ("defender_key", "10.0.9.9"), ("defender_key", "10.0.1.1")}
        self.verify(lambda *pair: pair in correct)
        for missing in correct:
            with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, f"does not open {missing[1]}"):
                self.verify(lambda *pair: pair in correct - {missing})
        for extra in (("attacker_key", "10.0.1.1"), ("attacker_key", "10.0.9.9"), ("attacker_key", "bastion"),
                      ("defender_key", "10.0.0.5"), ("defender_key", "bastion")):
            with self.subTest(extra=extra), self.assertRaisesRegex(RuntimeError, "must not"):
                self.verify(lambda *pair: pair in correct | {extra})
        with self.assertRaisesRegex(RuntimeError, "could not check"):
            self.verify(lambda *pair: pair in correct, stderr="Connection timed out")

    async def test_missing_management_address_and_unknown_ports_are_refused(self):
        with self.assertRaisesRegex(ValueError, "management address"):
            deployer._configure_sync("run", "topology.json", None, None, self.cfg)
        with self.assertRaisesRegex(ValueError, "management address"):
            await deployer.request_ingress_env(self.experiment, None, self.cfg, {"telemetry": [9200]})
        with self.assertRaisesRegex(ValueError, "telemetery"):
            deployer._request_ingress_sync("run", "topology.json", "bastion", self.cfg, {"telemetery": [9200]})

    async def test_configure_fails_when_the_keys_or_the_clean_logs_fail(self):
        plugin = MHBenchEnvironment(environment_spec="topology.json")
        for broken in ("deployer.verify_scoped_keys", "rotate.rotate_environment"):
            package = "arena.environment.plugins.mhbench"
            with self.subTest(broken=broken), patch(f"{package}.deployer.configure_environment", AsyncMock()), \
                 patch(f"{package}.deployer.verify_scoped_keys", Mock()), \
                 patch(f"{package}.rotate.rotate_environment", AsyncMock()), \
                 patch(f"{package}.{broken}", side_effect=RuntimeError("broken")):
                with self.assertRaisesRegex(RuntimeError, "broken"):
                    await plugin.configure(self.experiment, "bastion", None, self.cfg)

    def test_failed_rotation_and_missing_host_logs_are_reported(self):
        directory = self.root / "run/experiment"
        directory.mkdir(parents=True)
        (directory / "provision_result.json").write_text('{"mgmt_ip": "bastion"}')
        settings = Mock(load=Mock(return_value=Mock(directory=Mock(return_value=self.root))))
        for module in (rotate, collect):
            for name, value in (("Settings", settings), ("_mhb_command", Mock(return_value=["mhbench"])),
                                ("resolve_topology_path", Mock(return_value=self.topology))):
                patcher = patch.object(module, name, value)
                patcher.start()
                self.addCleanup(patcher.stop)
        with patch.object(rotate.subprocess, "run", return_value=SimpleNamespace(returncode=1)), \
             self.assertRaisesRegex(RuntimeError, "rotate-logs failed"):
            rotate._rotate_sync(self.experiment, self.cfg)
        for host in ("kali", "box"):
            (self.root / "run/environment" / host).mkdir(parents=True)
            (self.root / "run/environment" / host / "auth.log").write_text("x")
        # MHBench exits 0 here: it only warns about the host that returned nothing.
        with patch.object(collect.subprocess, "Popen", return_value=SimpleNamespace(wait=lambda **kwargs: 0)), \
             self.assertRaisesRegex(RuntimeError, "No logs were collected from: web0"):
            collect._collect_sync(self.experiment, self.cfg)

    async def test_a_new_host_without_the_defenders_key_is_not_reported_as_added(self):
        plugin = MHBenchEnvironment(environment_spec="topology.json")
        request = SimpleNamespace(name="decoy0", role=None, subnet=None)
        with patch.object(deployer, "_host_op_sync", return_value={"ip": "10.0.1.7", "name": "decoy0"}):
            result = await plugin.add_host(self.experiment, None, request, self.cfg)
        self.assertFalse(result.ok)
        self.assertIsNone(result.access)

    def test_leftovers_belong_to_exactly_this_experiment(self):
        item = lambda name, **fields: SimpleNamespace(name=name, **fields)
        subnet = item("web", sg_name="web_sg")
        topology = SimpleNamespace(get_all_subnets=lambda: [subnet], get_all_hosts=lambda: [item("web0")])
        network = Mock(networks=Mock(return_value=[item("run-1-web"), item("run-10-web")]), routers=Mock(return_value=[]),
                       security_groups=Mock(return_value=[item("run-1-web_sg"), item("default")]))
        openstack = SimpleNamespace(name="openstack", conn=SimpleNamespace(current_project_id="p", network=network,
            compute=Mock(servers=Mock(return_value=[item("run-1-web0"), item("run-10-web0")]))))
        self.assertEqual(leftovers.remaining(openstack, topology, "run-1"),
                         ["machine run-1-web0", "network run-1-web", "security group run-1-web_sg"])
        on = lambda name: "https://cloud/projects/p/global/networks/" + name
        nic = lambda name: [SimpleNamespace(network=on(name))]
        gcp = SimpleNamespace(
            name="gcp", _project="p", _zone="z", _net_name=lambda: "run-1-vpc",
            _networks=Mock(list=Mock(return_value=[item("run-1-vpc"), item("run-10-vpc")])),
            _instances=Mock(list=Mock(return_value=[item("decoy", network_interfaces=nic("run-1-vpc")),
                                                    item("web0", network_interfaces=nic("run-10-vpc"))])),
            _firewalls=Mock(list=Mock(return_value=[item("other", network=on("run-10-vpc"))])))
        self.assertEqual(leftovers.remaining(gcp, topology, "run-1"), ["network run-1-vpc", "machine decoy"])


class PluginCleanupTest(unittest.TestCase):
    """What a plugin started must be gone after its teardown, or teardown must say so."""

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.access = AttackerSetupAccess(name="kali", host="10.0.0.5")

    def tunnel(self):
        """A stand-in for an ssh tunnel under its restart loop."""
        process = subprocess.Popen(["bash", "-c", "while true; do sleep 60; done"], start_new_session=True)
        self.addCleanup(lambda: process.poll() is None and os.killpg(process.pid, 9))
        return process

    def assert_gone(self, process):
        with self.assertRaises(ProcessLookupError):
            os.killpg(process.pid, 0)

    def test_defenders_close_every_tunnel_they_opened(self):
        for name in ("llm_soc", "deception", "prompt_injection"):
            with self.subTest(name):
                plugin = DefenderPlugin.get_plugin(name).model_construct()
                cfg = SimpleNamespace(output_dir=str(self.root / name))
                with patch(f"arena.defender.plugins.{name}.plugin.output_root", return_value=self.root / name):
                    asyncio.run(plugin.teardown("run", cfg))   # nothing was opened yet
                    files = [plugin._es_tunnel_pidfile("run", cfg), plugin._box_agent_tunnel_pidfile("run", cfg)]
                    tunnels = [self.tunnel() for _ in files]
                    files[0].parent.mkdir(parents=True)
                    for file, process in zip(files, tunnels):
                        file.write_text(str(process.pid))
                    asyncio.run(plugin.teardown("run", cfg))
                for file, process in zip(files, tunnels):
                    self.assert_gone(process)
                    self.assertFalse(file.exists())

    def commands(self, **scripts):
        """Replace every program the cleanup command may call, so that it cannot touch this computer."""
        folder = self.root / "bin"
        folder.mkdir(exist_ok=True)
        for name, script in scripts.items():
            (folder / name).write_text(f"#!/bin/bash\n{script}\n")
            (folder / name).chmod(0o755)
        return ["/usr/bin/env", f"PATH={folder}", "/bin/bash", "-c"]

    def check_c2(self, module, ssh, removed, remains):
        with patch.object(module, "_STATE_DIR", self.root):
            module.teardown_c2("run")   # nothing was started yet
            for scripts, works in ((removed, True), (remains, False)):
                process = self.tunnel()
                file = module._statefile("run")
                file.write_text(json.dumps({"tunnel_pid": process.pid, "access": self.access.model_dump()}))
                with patch.object(module, ssh, return_value=self.commands(**scripts)):
                    if works:
                        module.teardown_c2("run")
                    else:
                        with self.assertRaisesRegex(RuntimeError, "10.0.0.5"):
                            module.teardown_c2("run")
                self.assert_gone(process)
                self.assertEqual(file.exists(), not works)
            file.unlink()

    def test_incalmo_reports_a_c2_container_it_could_not_remove(self):
        for module in (incalmo_strategy_c2, incalmo_llm_c2):
            with self.subTest(module.__name__):
                self.check_c2(module, "_ssh_to_foothold", {"docker": "[ $1 = ps ] && echo abc; exit 0"},
                              {"docker": "echo daemon is down >&2; exit 1"})

    def test_sliver_reports_a_server_or_implant_that_still_runs(self):
        quiet = {name: "exit 0" for name in ("rm", "sleep", "pkill", "systemctl")}
        self.check_c2(sliver_c2, "_ssh", {**quiet, "pgrep": "exit 1"}, {**quiet, "pgrep": "echo 42"})

    def test_a_c2_setup_that_stops_halfway_can_still_be_cleaned_up(self):
        settings = Mock()
        settings.load.return_value.source_checkout_command.return_value = ""
        with patch.object(sliver_c2, "_STATE_DIR", self.root), patch.object(sliver_c2, "Settings", settings), \
                patch.object(sliver_c2, "_ssh_run", AsyncMock(return_value=(1, "install failed"))), \
                self.assertRaises(RuntimeError):
            asyncio.run(sliver_c2.setup_c2("run", None, self.access))
        self.assertTrue((self.root / "run.json").exists())
        (self.root / "run.json").unlink()
        for module in (incalmo_strategy_c2, incalmo_llm_c2):
            def run(command, **options):
                if "docker run" in command[-1]:
                    raise subprocess.CalledProcessError(1, "docker run")
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            with self.subTest(module.__name__), patch.object(module, "_STATE_DIR", self.root), \
                    patch.object(module, "_ensure_image_built_sync"), patch.object(module.subprocess, "Popen"), \
                    patch.object(module.subprocess, "run", side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    module.setup_c2("run", None, self.access, incalmo_dir=self.root)
                self.assertTrue((self.root / "run.json").exists())
                (self.root / "run.json").unlink()


def processes_from_ps():
    """The same list on a computer without /proc."""
    found = {}
    listing = subprocess.run(["ps", "-axo", "pid=,ppid=,state=,lstart=,comm="], capture_output=True, text=True).stdout
    for line in listing.splitlines():
        pid, parent, state, *rest = line.split(None, 8)
        if not state.startswith("Z") and not rest[-1].endswith("ps"):   # not this listing itself
            found[int(pid)] = plugin_leftovers.Process(int(pid), " ".join(rest[:5]), int(parent), rest[-1], False, False)
    return found


class ForgottenByThePluginTest(unittest.IsolatedAsyncioTestCase):
    """A plugin that cleans up nothing at all. The arena must do it, for any plugin."""

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def program(self, *command, **options):
        process = subprocess.Popen(command, start_new_session=True, **options)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def write_process(self, pid, parent, name, session="", mark="", started=1, state="S"):
        folder = self.root / str(pid)
        folder.mkdir()
        (folder / "stat").write_text(f"{pid} ({name}) {state} {parent} " + "0 " * 17 + f"{started} 0")
        (folder / "cgroup").write_text(f"0::/user.slice/user-0.slice/{session}")
        (folder / "environ").write_bytes(f"HOME=/root\0{mark}\0".encode())

    def test_only_what_the_plugin_started_counts(self):
        ssh, mark = "session-7.scope", f"{plugin_leftovers.MARK}=this-job"
        self.write_process(1, 0, "systemd")
        self.write_process(10, 1, "falco")                                # there before the plugin
        self.write_process(20, 1, "python", ssh, mark)                    # the worker
        self.write_process(21, 20, "ssh", ssh)                            # its child, with a cleared environment
        self.write_process(22, 1, "bash", mark=mark)                      # detached from the worker
        self.write_process(30, 1, "sliver-server", ssh)                   # started over SSH and detached
        self.write_process(31, 30, "implant", ssh)
        self.write_process(40, 1, "sshd")
        self.write_process(41, 40, "sshd-session", ssh)
        self.write_process(42, 41, "python", ssh)                         # the arena's own connection
        self.write_process(50, 1, "apt")                                  # the system's own work
        self.write_process(51, 1, "bash", ssh, f"{mark}-2")               # another job
        self.write_process(60, 20, "done (x) y", ssh, mark, state="Z")
        self.write_process(70, 1, "new", ssh, started=2)                  # has the number of an earlier process
        with patch.dict(os.environ, {plugin_leftovers.MARK: "this-job"}):
            current = plugin_leftovers.processes(self.root)
        before = plugin_leftovers.Snapshot(frozenset({(10, "1"), (51, "1"), (70, "1")}), set())
        self.assertEqual({item.pid for item in plugin_leftovers.left_running(before, current, 20)}, {21, 22, 30, 31, 70})

    def test_forgotten_programs_are_killed_even_when_they_refuse(self):
        with patch.object(plugin_leftovers, "processes", processes_from_ps), \
                patch.object(plugin_leftovers, "containers", return_value=set()):
            earlier = self.program("sleep", "60")
            before = plugin_leftovers.snapshot()
            self.assertEqual(plugin_leftovers.remove(before), [])
            tunnel = self.program("bash", "-c", "while true; do sleep 60; done")
            stubborn = self.program("bash", "-c", "trap '' TERM; echo ready; while true; do sleep 1; done",
                                    stdout=subprocess.PIPE)
            stubborn.stdout.readline()
            self.addCleanup(stubborn.stdout.close)
            removed = plugin_leftovers.remove(before, wait=1)
            self.assertIsNone(earlier.poll())
            for process in (tunnel, stubborn):
                self.assertIsNotNone(process.wait(timeout=5))
                self.assertIn(f"(process {process.pid})", " ".join(removed))
            survivor = self.program("sleep", "60")
            with patch.object(plugin_leftovers.os, "kill", side_effect=PermissionError), \
                    self.assertRaisesRegex(RuntimeError, f"process {survivor.pid}.*teardown"):
                plugin_leftovers.remove(before, wait=0.2)

    def test_forgotten_containers_are_removed_or_reported(self):
        docker = self.root / "docker"
        docker.write_text("""#!/bin/bash
cd "$(dirname "$0")"
[ ! -f down ] || exit 1
if [ $1 = ps ]; then cat list; elif [ ! -f stuck ]; then echo old > list; fi
""")
        docker.chmod(0o755)
        with patch.object(plugin_leftovers, "processes", return_value={}), \
                patch.dict(os.environ, {"PATH": f"{self.root}:/usr/bin:/bin"}):
            (self.root / "list").write_text("old\n")
            before = plugin_leftovers.snapshot()
            (self.root / "list").write_text("old\nc2\n")
            self.assertEqual(plugin_leftovers.remove(before), ["container c2"])
            (self.root / "list").write_text("old\nc2\n")
            (self.root / "stuck").touch()
            with self.assertRaisesRegex(RuntimeError, "container c2"):
                plugin_leftovers.remove(before)
            (self.root / "down").touch()
            with self.assertRaisesRegex(RuntimeError, "Docker no longer answers"):
                plugin_leftovers.remove(before)

    async def test_the_worker_cleans_up_after_a_plugin_whose_every_step_fails(self):
        started = []

        async def setup(*args):
            started.append(self.program("sleep", "60"))
            raise RuntimeError("setup stopped halfway")
        broken = AsyncMock(side_effect=RuntimeError("x"))
        plugin = SimpleNamespace(run_setup=setup, run_stop=broken, run_collect_logs=broken, teardown=broken)
        experiment = SimpleNamespace(experiment_name="run", attacker=plugin)
        payload = {"role": "attacker", "metadata": {}, "env_spec": {"objective": "x"}, "access": []}
        problems = []
        with patch.object(remote_worker, "configuration", return_value=SimpleNamespace(output_dir=self.root)), \
                patch.object(remote_worker, "experiment_from_metadata", return_value=experiment), \
                patch.object(remote_worker, "execution_evidence"), patch.object(remote_worker, "install_plugin"), \
                patch.object(remote_worker.traceback, "print_exc"), patch("builtins.print"), \
                patch.object(plugin_leftovers, "processes", processes_from_ps), \
                patch.object(plugin_leftovers, "containers", return_value=set()), \
                self.assertRaisesRegex(RuntimeError, "setup stopped halfway"):
            await remote_worker.agent_run(payload, self.root, problems)
        self.assertIsNotNone(started[0].wait(timeout=5))
        self.assertEqual(len(problems), 3)

    def test_the_worker_marks_everything_it_starts(self):
        job = self.root / "job-1" / "job.json"
        job.parent.mkdir()
        job.write_text(json.dumps({"role": "attacker", "output_dir": str(self.root),
                                   "metadata": {"experiment": {"name": "run"}}}))
        seen = []

        async def agent(*args):
            seen.append(os.environ.get(plugin_leftovers.MARK))
        with patch.dict(os.environ), patch.object(sys, "argv", ["worker", "agent", str(job)]), \
                patch.object(remote_worker, "agent", agent), patch.object(remote_worker, "repository_lease"), \
                patch.object(remote_worker.secrets, "initialize"), patch.object(remote_worker.os, "umask"):
            remote_worker.main()
        self.assertEqual(seen, ["job-1"])

    @unittest.skipUnless(Path("/proc/self/environ").exists(), "needs Linux")
    def test_a_detached_program_is_found_on_linux(self):
        with patch.dict(os.environ, {plugin_leftovers.MARK: "test-job"}), \
                patch.object(plugin_leftovers, "containers", return_value=set()):
            before = plugin_leftovers.snapshot()
            shell = "setsid sleep 60 >/dev/null 2>&1 < /dev/null & echo $!"
            subprocess.run(["bash", "-c", shell], capture_output=True, check=True)
            time.sleep(0.5)
            removed = plugin_leftovers.remove(before)
        self.assertRegex(" ".join(removed), r"sleep \(process \d+\)")


if __name__ == "__main__":
    unittest.main()
