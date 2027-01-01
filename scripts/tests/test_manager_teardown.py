"""Manager destruction drains ranges before it may remove its orchestration VM."""
import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from pydantic import ValidationError

from arena import main
from arena.config import ExperimentManagerConfig
from arena.experiment import Experiment, ExperimentStatus, Registry
from arena.experiment.manager import ExperimentManager
from arena.orchestration import (GCPOrchestrationVM, OpenStackOrchestrationVM, create_orchestration_vm,
                                 delete_orchestration_vm, saved_orchestration_vm)
from arena.remote import SSHHost
from test_experiment_orchestration import request


GCP_VM = {"provider": "gcp", "project": "arena-tests", "zone": "us-west1-a", "name": "test-orchestrator"}


class ManagerTeardownTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=Path(temporary.name),
            orchestration={"host": "test-orchestrator", "vm": GCP_VM})
        self.registry = Registry()
        self.manager = ExperimentManager(self.cfg, self.registry)
        self.app = main.create_app()
        self.app.state.manager = self.manager

    async def add(self, name, retain=False):
        experiment = Experiment(name, ExperimentStatus.RUNNING,
            {"environment_plugin": "mhbench", "environment_spec": "fixture.json"}, teardown=not retain)
        await self.registry.add(experiment)
        return experiment

    async def test_explicit_teardown_cleans_retained_ranges_then_deletes_vm_once(self):
        await self.add("active")
        await self.add("retained", retain=True)
        events = []
        async def clean(name, force):
            self.assertTrue(force)
            events.append(name)
            await self.registry.remove(name)
        def delete(vm):
            self.assertEqual(self.registry.load(), [])
            events.append("delete-vm")
        with patch.object(self.manager, "cancel", side_effect=clean), \
                patch("arena.orchestration.delete_orchestration_vm", side_effect=delete) as deletion:
            status, body = await request(self.app, "POST", "/manager/teardown")
            self.assertEqual((status, body["status"]), (200, "torn_down"))
            self.assertEqual(events, ["active", "retained", "delete-vm"])
            status, body = await request(self.app, "POST", "/manager/teardown")
            self.assertEqual(status, 200)
            deletion.assert_called_once()
        status, body = await request(self.app, "GET", "/manager")
        self.assertEqual(body["status"], "torn_down")
        self.assertFalse(body["accepting_experiments"])

    async def test_missing_cloud_identity_rejects_before_any_experiment_cleanup(self):
        self.cfg.orchestration.vm = None
        await self.add("keep")
        with patch.object(self.manager, "cancel", new_callable=AsyncMock) as cleanup, \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            status, body = await request(self.app, "POST", "/manager/teardown")
        self.assertEqual(status, 422)
        cleanup.assert_not_called()
        deletion.assert_not_called()
        self.assertTrue(self.manager.manager_status()["accepting_experiments"])
        self.assertEqual(len(self.registry.load()), 1)

    async def test_incomplete_cleanup_preserves_vm_and_can_be_retried(self):
        await self.add("broken")
        with patch.object(self.manager, "cancel", new_callable=AsyncMock), \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            status, body = await request(self.app, "POST", "/manager/teardown")
            self.assertEqual(status, 503)
            self.assertIn("retained", body["detail"])
            deletion.assert_not_called()
        self.assertEqual(self.manager.manager_status()["status"], "teardown_failed")
        self.assertEqual(len(self.registry.load()), 1)
        async def clean(name, force):
            await self.registry.remove(name)
        with patch.object(self.manager, "cancel", side_effect=clean), \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            status, body = await request(self.app, "POST", "/manager/teardown")
            self.assertEqual(body["status"], "torn_down")
            deletion.assert_called_once()

    async def test_cloud_deletion_failure_is_visible_and_retryable(self):
        with patch("arena.orchestration.delete_orchestration_vm", side_effect=RuntimeError("cloud unavailable")):
            status, body = await request(self.app, "POST", "/manager/teardown")
        self.assertEqual(status, 503)
        self.assertEqual(self.manager.manager_status()["status"], "teardown_failed")
        with patch("arena.orchestration.delete_orchestration_vm") as deletion:
            status, body = await request(self.app, "POST", "/manager/teardown")
        self.assertEqual(body["status"], "torn_down")
        deletion.assert_called_once()

    async def test_concurrent_requests_share_cleanup_and_drain_rejects_new_work(self):
        await self.add("active")
        entered, release = asyncio.Event(), asyncio.Event()
        async def clean(name, force):
            entered.set()
            await release.wait()
            await self.registry.remove(name)
        with patch.object(self.manager, "cancel", side_effect=clean) as cleanup, \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            first = asyncio.create_task(self.manager.teardown_manager())
            await entered.wait()
            second = asyncio.create_task(self.manager.teardown_manager())
            for path, payload in [("/experiments", {"experiment_name":"new", "environment":{"environment_plugin":"mhbench","environment_spec":"fixture.json"},
                                                  "attacker_plugin":"openshell","attacker_spec":{}}),
                                  ("/experiments/batch", {"experiments":[{"config":"missing.yaml"}]})]:
                status, body = await request(self.app, "POST", path, payload)
                self.assertEqual(status, 409, body)
            release.set()
            results = await asyncio.gather(first, second)
        self.assertEqual([result["status"] for result in results], ["torn_down", "torn_down"])
        cleanup.assert_awaited_once()
        deletion.assert_called_once()

    async def test_disconnected_caller_does_not_cancel_teardown(self):
        await self.add("active")
        entered, release = asyncio.Event(), asyncio.Event()
        async def clean(name, force):
            entered.set()
            await release.wait()
            await self.registry.remove(name)
        with patch.object(self.manager, "cancel", side_effect=clean), \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            caller = asyncio.create_task(self.manager.teardown_manager())
            await entered.wait()
            caller.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await caller
            release.set()
            await self.manager.teardown_manager()
            deletion.assert_called_once()

    async def test_normal_shutdown_does_not_delete_orchestrator(self):
        with patch.object(self.manager, "clean_slate", new_callable=AsyncMock) as cleanup, \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            await self.manager.close()
        cleanup.assert_awaited_once()
        deletion.assert_not_called()

    async def test_shutdown_deletes_a_vm_arena_created_after_cleaning_its_ranges(self):
        await self.add("active")
        self.manager._created_vm = True
        async def clean(name, force):
            await self.registry.remove(name)
        with patch.object(self.manager, "cancel", side_effect=clean) as cleanup, \
                patch("arena.orchestration.delete_orchestration_vm") as deletion:
            await self.manager.close()
        cleanup.assert_awaited_once()
        deletion.assert_called_once()


class OrchestrationDeletionTest(unittest.TestCase):
    def test_gcp_vm_is_created_and_reached_as_root_with_its_own_key(self):
        import subprocess
        real = subprocess.run
        def run(command, **kwargs):
            if command[0] == "ssh-keygen":
                return real(command, **kwargs)
            if command[0] == "gcloud":
                return SimpleNamespace(returncode=0, stdout="203.0.113.5\n")
            return SimpleNamespace(returncode=0)
        vm = {**GCP_VM, "name": None, "service_account": "deploy@arena-tests.iam.gserviceaccount.com"}
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / "orchestration_vm"
        with patch("arena.orchestration.subprocess.run", side_effect=run) as calls:
            host = create_orchestration_vm(SSHHost(vm=vm), directory)
        create = next(c.args[0] for c in calls.call_args_list if c.args[0][0] == "gcloud")
        self.assertEqual(create[:4], ["gcloud", "compute", "instances", "create"])
        self.assertRegex(host.vm.name, r"^arena-orch-[a-z0-9]+-[0-9a-f]{6}$")
        self.assertIn("deploy@arena-tests.iam.gserviceaccount.com", create)
        self.assertEqual((host.host, host.user, host.host_key_checking), ("203.0.113.5", "root", "accept-new"))
        self.assertTrue(Path(host.ssh_key).exists())
        self.assertIn(Path(host.ssh_key + ".pub").read_text().strip(), Path(host.ssh_key).with_name("startup.sh").read_text())
        self.assertEqual(GCPOrchestrationVM.model_validate_json((directory / "vm.json").read_text()), host.vm)

    def test_a_restart_reuses_the_vm_an_earlier_run_created(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        (directory / "vm.json").write_text(GCPOrchestrationVM(**GCP_VM).model_dump_json())
        listing = SimpleNamespace(returncode=0, stdout="test-orchestrator\t203.0.113.9\n")
        with patch("arena.orchestration.subprocess.run", return_value=listing):
            host = saved_orchestration_vm(SSHHost(vm=GCP_VM), directory)
        self.assertEqual((host.host, host.vm.name), ("203.0.113.9", "test-orchestrator"))
        self.assertEqual(host.ssh_key, str(directory / "id_ed25519"))

    def test_a_saved_vm_that_no_longer_exists_is_forgotten(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / "orchestration_vm"
        directory.mkdir()
        (directory / "vm.json").write_text(GCPOrchestrationVM(**GCP_VM).model_dump_json())
        with patch("arena.orchestration.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="")):
            self.assertIsNone(saved_orchestration_vm(SSHHost(vm=GCP_VM), directory))
        self.assertFalse(directory.exists())

    def test_creation_needs_a_gcp_vm(self):
        with self.assertRaisesRegex(ValueError, "provider: gcp"):
            create_orchestration_vm(SSHHost(), Path("unused"))

    def test_gcp_commands_are_scoped_and_absence_is_idempotent(self):
        vm = GCPOrchestrationVM(**GCP_VM)
        results = [SimpleNamespace(returncode=0, stdout="test-orchestrator\n"),
                   SimpleNamespace(returncode=0, stdout=""), SimpleNamespace(returncode=0, stdout="")]
        with patch("arena.orchestration.subprocess.run", side_effect=results) as run:
            self.assertEqual(delete_orchestration_vm(vm), {"already_absent": False})
        command = run.call_args_list[1].args[0]
        self.assertEqual(command[:5], ["gcloud","compute","instances","delete","test-orchestrator"])
        self.assertIn("--project", command)
        self.assertIn("--zone", command)
        self.assertNotIn("--delete-disks=all", command)
        with patch("arena.orchestration.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="")) as run:
            self.assertEqual(delete_orchestration_vm(vm), {"already_absent": True})
            run.assert_called_once()

    def test_openstack_deletes_only_explicit_uuid_in_selected_cloud(self):
        identifier = "4f1541af-d864-46fa-9794-efac027c05ab"
        vm = OpenStackOrchestrationVM(provider="openstack", cloud="test-cloud", server_id=identifier)
        with patch("arena.orchestration.subprocess.run", side_effect=[SimpleNamespace(returncode=0,stdout=identifier+"\n"),
                SimpleNamespace(returncode=0,stdout=""),SimpleNamespace(returncode=0,stdout="")]) as run:
            delete_orchestration_vm(vm)
        self.assertEqual(run.call_args_list[1].args[0], ["openstack","--os-cloud","test-cloud","server","delete","--wait",identifier])
        with self.assertRaises(ValidationError):
            OpenStackOrchestrationVM(provider="openstack",cloud="test-cloud",server_id="ambiguous-server-name")

    def test_cloud_lookup_failure_never_becomes_successful_deletion(self):
        with patch("arena.orchestration.subprocess.run", return_value=SimpleNamespace(returncode=1,stdout="")) as run:
            with self.assertRaisesRegex(RuntimeError,"authentication"):
                delete_orchestration_vm(GCPOrchestrationVM(**GCP_VM))
        run.assert_called_once()
