"""The orchestration VM removes itself when nobody uses it, and never while somebody does."""
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pydantic import ValidationError

from arena import idle_vm, orchestration, remote
from arena.orchestration import GCPOrchestrationVM, OpenStackOrchestrationVM
from arena.remote import SSHHost
from arena.remote_worker import environment_operation_evidence

GCP = GCPOrchestrationVM(provider="gcp", project="lab", zone="us-west1-a", name="orchestrator")
OPENSTACK = OpenStackOrchestrationVM(provider="openstack", cloud="lab", server_id="12345678-1234-5678-1234-567812345678")


class IdleVMTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "idle").mkdir()
        (self.root / "requests").mkdir()
        (self.root / "idle" / "owner").write_text("me")
        self.minute = 0
        self.events = {}      # minute -> what happens then
        self.actions = []

    def record(self, name, operation, state):
        environment_operation_evidence(SimpleNamespace(output_dir=self.root / "output"), name, operation, state)

    def request(self):
        os.utime(self.root / "requests", (self.minute * 60, self.minute * 60))

    def watch(self, until, vm=GCP, delete=None):
        """Run the watcher on a clock where every check takes a minute, and return the actions it took."""
        def sleep(seconds):
            self.minute += seconds / 60
            for minute in [minute for minute in self.events if minute <= self.minute]:
                self.events.pop(minute)()
            if self.minute >= until:
                (self.root / "idle" / "owner").unlink(missing_ok=True)
        clock = SimpleNamespace(sleep=sleep, monotonic=lambda: self.minute * 60, ctime=lambda: "now")

        def act(name, error=None):
            self.actions.append((name, self.minute))
            if error:
                raise error
        with patch.object(idle_vm, "time", clock), patch("builtins.print"), \
                patch.object(idle_vm, "delete", side_effect=lambda vm: act("delete", delete)), \
                patch.object(idle_vm, "power_off", side_effect=lambda: act("power off")), \
                patch.object(idle_vm.subprocess, "run", return_value=SimpleNamespace(stdout=self.logged_in)):
            idle_vm.watch(self.root, vm, "me")
        return self.actions

    logged_in = ""

    def test_an_idle_vm_is_deleted_after_the_period(self):
        self.assertEqual(self.watch(until=170), [("delete", 120)])

    def test_it_powers_off_when_it_cannot_delete_itself_and_tries_again_later(self):
        actions = self.watch(until=200, delete=RuntimeError("403"))
        self.assertEqual(actions[:2], [("delete", 120), ("power off", 120)])
        self.assertEqual(actions[2][0], "delete")

    def test_a_request_starts_the_period_again(self):
        self.events[100] = self.request
        self.assertEqual(self.watch(until=250), [("delete", 220)])

    def test_a_range_of_any_manager_keeps_the_vm_however_long_it_runs(self):
        self.record("theirs", "provision", "started")
        self.record("theirs", "provision", "completed")
        self.events[600] = lambda: self.record("theirs", "teardown", "failed")
        self.events[900] = lambda: self.record("theirs", "teardown", "completed")
        [(action, minute)] = self.watch(until=1050)
        self.assertEqual(action, "delete")
        self.assertGreaterEqual(minute, 1019)

    def test_a_range_deployed_again_or_an_unreadable_record_keeps_the_vm(self):
        for operation, state in (("provision", "started"), ("teardown", "completed"), ("provision", "started")):
            self.record("again", operation, state)
        self.record("done", "provision", "started")
        self.record("done", "teardown", "completed")
        self.record("damaged", "teardown", "completed")
        with (self.root / "output/damaged/orchestration/operations.jsonl").open("a") as stream:
            stream.write('{"operation": ')
        self.assertEqual(idle_vm.existing_ranges(self.root), ["again", "damaged"])
        self.assertEqual(self.watch(until=500), [])

    def test_a_person_who_is_logged_in_keeps_the_vm(self):
        self.logged_in = "ana pts/0"
        self.assertEqual(self.watch(until=500), [])

    def test_the_vm_stays_when_its_use_cannot_be_checked(self):
        with patch.object(idle_vm, "existing_ranges", side_effect=OSError("disk")):
            self.assertEqual(self.watch(until=500), [])

    def test_a_newer_watcher_replaces_this_one(self):
        self.events[60] = lambda: (self.root / "idle" / "owner").write_text("newer")
        self.assertEqual(self.watch(until=500), [])

    def arm(self, vm, **patches):
        with patch.multiple(idle_vm, in_use=Mock(return_value=None), **patches), \
                patch.object(idle_vm.subprocess, "Popen") as watcher:
            return idle_vm.arm(self.root, vm), watcher

    def test_arming_says_what_will_happen(self):
        answer, watcher = self.arm(GCP, check_identity=Mock(), check_deletion=Mock())
        self.assertEqual((answer["when_idle"], answer["problem"], answer["after_minutes"]), ("delete", None, 120))
        self.assertEqual(watcher.call_args.args[0][-1], (self.root / "idle/owner").read_text())
        for code, outcome in ((0, "power off"), (1, "nothing")):
            with patch.object(idle_vm.subprocess, "run", return_value=SimpleNamespace(returncode=code)):
                answer, _ = self.arm(GCP, check_identity=Mock(), check_deletion=Mock(side_effect=RuntimeError("no permission")))
            self.assertEqual(answer["when_idle"], outcome)
            self.assertIn("no permission", answer["problem"])

    def test_an_identity_of_another_machine_is_refused(self):
        gcp = {"project/project-id": "lab", "instance/zone": "projects/1/zones/us-west1-a", "instance/name": "orchestrator"}
        with patch.object(idle_vm, "_metadata", side_effect=gcp.get):
            idle_vm.check_identity(GCP)
            with patch.object(idle_vm, "_gcp") as call, self.assertRaisesRegex(idle_vm.WrongMachine, "config.yaml"):
                idle_vm.delete(GCP.model_copy(update={"name": "someone-elses"}))
            call.assert_not_called()
        with patch.object(idle_vm, "_http", return_value=json.dumps({"uuid": "other"})):
            with self.assertRaises(SystemExit):
                self.arm(OPENSTACK)
        self.assertEqual((self.root / "idle/owner").read_text(), "me")

    def test_only_this_machine_is_deleted_in_the_cloud(self):
        def http(url, method="GET", headers=None, body=None):
            calls.append((method, url))
            return '{"access_token": "t"}' if "token" in url else '{"permissions": []}'
        calls = []
        with patch.object(idle_vm, "check_identity"), patch.object(idle_vm, "_http", side_effect=http):
            idle_vm.delete(GCP)
            self.assertEqual(calls[-1], ("DELETE", "https://compute.googleapis.com/compute/v1/projects/lab/zones/"
                                                   "us-west1-a/instances/orchestrator"))
            with self.assertRaisesRegex(RuntimeError, "compute.instances.delete"):
                idle_vm.check_deletion(GCP)
        with patch.object(idle_vm, "check_identity"), \
                patch.object(idle_vm.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            idle_vm.delete(OPENSTACK)
        self.assertEqual(run.call_args.args[0][1:], ["--os-cloud", "lab", "server", "delete", str(OPENSTACK.server_id)])


class ManagerSideTest(unittest.TestCase):
    def host(self, vm):
        return SSHHost(host="orchestrator", vm=vm)

    def test_only_a_vm_that_arena_may_delete_is_armed(self):
        with patch.object(remote, "run", return_value=b'{"when_idle": "delete"}') as run:
            self.assertEqual(orchestration.delete_when_idle(self.host(GCP), "/opt/arena/adapters/1"), {"when_idle": "delete"})
            self.assertIn("arena.idle_vm arm /opt/arena", run.call_args.args[1])
            for vm in (None, GCP.model_copy(update={"delete_after_idle_minutes": None})):
                self.assertIsNone(orchestration.delete_when_idle(self.host(vm), "/root"))
                self.assertEqual(run.call_args.args[1], "rm -f /opt/arena/idle/owner")

    def test_a_missing_vm_is_explained(self):
        lost = SimpleNamespace(returncode=255, stderr=b"Connection timed out", stdout=b"")
        with patch.object(remote.subprocess, "run", return_value=lost):
            with self.assertRaisesRegex(RuntimeError, "deletes itself after 120 minutes.*config.yaml"):
                remote.run(self.host(GCP), "true")
            with self.assertRaises(RuntimeError) as failure:
                remote.run(self.host(None), "true")
        self.assertNotIn("deletes itself", str(failure.exception))

    def test_a_period_too_short_to_work_with_is_refused(self):
        with self.assertRaises(ValidationError):
            GCPOrchestrationVM(provider="gcp", project="lab", zone="us-west1-a", name="x", delete_after_idle_minutes=1)

    def test_the_real_watcher_starts_and_keeps_running(self):
        """Everything but the cloud, with real processes."""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            started = []

            def start(*args, **kwargs):
                started.append(launch(*args, **kwargs))
                return started[-1]
            launch = subprocess.Popen
            with patch.object(idle_vm, "check_identity"), patch.object(idle_vm, "check_deletion"), \
                    patch.object(idle_vm, "in_use", return_value=None), \
                    patch.object(idle_vm.subprocess, "Popen", side_effect=start):
                idle_vm.arm(root, GCP)
            [watcher] = started
            try:
                with self.assertRaises(subprocess.TimeoutExpired):   # it keeps running
                    watcher.wait(timeout=3)
            finally:
                watcher.kill()
                watcher.wait()
            self.assertEqual((root / "idle/watch.log").read_text(), "")


if __name__ == "__main__":
    unittest.main()
