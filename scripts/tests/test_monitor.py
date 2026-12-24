"""The range monitor derives experiments from Google Cloud alone. Offline: responses are fixtures."""
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from monitor import gcp, model
from monitor import server as server_module
from monitor.server import Monitor, make_server

T0 = datetime(2026, 12, 5, 18, 0, tzinfo=timezone.utc)
API = "https://www.googleapis.com/compute/v1/projects/p/"


def at(minutes):
    return (T0 + timedelta(minutes=minutes)).isoformat()


def network(name, minute=0):
    return {"name": name, "creationTimestamp": at(minute)}


def subnetwork(name, net, cidr):
    return {"name": name, "network": f"{API}global/networks/{net}", "ipCidrRange": cidr}


def instance(vm_id, name, net, subnet="", status="RUNNING", minute=1, **extra):
    return {"id": vm_id, "name": name, "status": status, "zone": f"{API}zones/z", "machineType": f"{API}zones/z/machineTypes/e2-small",
            "creationTimestamp": at(minute), "networkInterfaces": [{
                "network": f"{API}global/networks/{net}", "subnetwork": f"{API}regions/r/subnetworks/{subnet}",
                "networkIP": "10.0.0.2"}], **extra}


def operation(verb, kind, name, minute, vm_id=None, subnet=None, error=None, op=None):
    """The first and last audit entries of one Compute operation."""
    op = op or f"{verb}-{name}-{minute}"
    entry = {"operation": {"id": op}, "resource": {"labels": {"instance_id": vm_id} if vm_id else {}},
             "protoPayload": {"methodName": f"v1.compute.{kind}.{verb}", "resourceName": f"projects/p/x/{kind}/{name}",
                              "authenticationInfo": {"principalEmail": "runner@example.com"}}}
    first, last = json.loads(json.dumps(entry)), json.loads(json.dumps(entry))
    first.update(timestamp=at(minute), insertId=op + "a")
    last.update(timestamp=at(minute + 0.5), insertId=op + "b")
    if subnet:
        first["protoPayload"]["request"] = {"networkInterfaces": [{"subnetwork": f"projects/p/regions/r/subnetworks/{subnet}"}]}
    if error:
        last["protoPayload"]["status"] = {"code": 9, "message": error}
    return [first, last]


def resources(**given):
    return {"networks": [], "subnetworks": [], "firewalls": [], "instances": [], "disks": [], **given}


def duplicate(name, minute):
    """Google also logs a delete without an operation."""
    entry = operation("delete", "networks", name, minute)[1]
    del entry["operation"]
    return entry


def build(entries=(), minute=10, recent=(), had_vms=None, **given):
    return model.build(resources(**given), list(entries), list(recent), had_vms, T0 + timedelta(minutes=minute))


def detail(run, entries=(), experiments=(), **given):
    return model.detail(run, resources(**given), list(entries), set(experiments))


class ModelTests(unittest.TestCase):
    def test_live_run_has_its_vms_and_topology(self):
        long = "e" * 45   # its subnet names are cut at 63 characters
        for name in ("exp", long):
            attacker, ring = [f"{name}-{s}-subnet-subnet"[:63] for s in ("attacker", "ring")]
            given = {"networks": [network(name + "-vpc"), network("lab-net")],
                     "subnetworks": [subnetwork(attacker, name + "-vpc", "10.1.0.0/24"),
                                     subnetwork(ring, name + "-vpc", "10.2.0.0/24")],
                     "firewalls": [{"network": f"{API}global/networks/{name}-vpc", "direction": "INGRESS", "allowed": [{}],
                                    "targetTags": [f"{name}-ring-subnet"], "sourceRanges": ["10.1.0.0/24", "10.2.0.0/24", "0.0.0.0/0"]}],
                     "instances": [instance("1", "attacker", name + "-vpc", attacker), instance("2", "host0", name + "-vpc", ring),
                                   instance("3", "orch", "lab-net", labels={"arena-role": "orchestration"})]}
            with self.subTest(name=name):
                view = build(**given)
                run, = view["runs"]
                self.assertEqual((run["experiment"], run["state"], run["vms"]), (name, "Up", 2))
                shown = detail(run, **given)
                self.assertEqual([(s["name"], s["role"], s["accepts_from"]) for s in shown["subnets"]],
                                 [("attacker", "attacker", []), ("ring", "target", ["attacker", "internet"])])
                self.assertEqual([v["name"] for v in shown["vms"]], ["attacker", "host0"])
                self.assertEqual([(v["name"], v["role"]) for v in view["shared"]], [("orch", "orchestration")])

    def test_live_states(self):
        created = operation("insert", "instances", "vm-1-host0", 38, "9", "exp-a-subnet")
        removed = operation("delete", "firewalls", "exp-a-ingress", 39)
        for expected, statuses, minute, recent in [
                ("Deploying", [], 5, []), ("Deploying", [], 39, created), ("Deploying", ["RUNNING", "STAGING"], 5, []),
                ("Stopped", ["RUNNING", "TERMINATED"], 5, []), ("Tearing down", ["RUNNING", "STOPPING"], 5, []),
                ("Tearing down", [], 45, created), ("Tearing down", [], 45, removed), ("Left over", [], 45, [])]:
            with self.subTest(expected=expected, statuses=statuses, minute=minute):
                vms = [instance(str(i), f"h{i}", "exp-vpc", status=s) for i, s in enumerate(statuses)]
                run, = build([], minute, recent, networks=[network("exp-vpc")], instances=vms)["runs"]
                self.assertEqual(run["state"], expected)

    def test_run_whose_vms_just_went_is_not_left_over(self):
        for seen, expected in [(89, "Tearing down"), (30, "Left over")]:
            run, = build([], 90, had_vms={"exp-vpc": T0 + timedelta(minutes=seen)}, networks=[network("exp-vpc")])["runs"]
            self.assertEqual(run["state"], expected)

    def test_history_of_a_reused_name(self):
        entries = [*operation("insert", "networks", "exp-vpc", 0),
                   *operation("delete", "networks", "exp-vpc", 5, error="in use"), duplicate("exp-vpc", 6),
                   *operation("delete", "networks", "exp-vpc", 8), duplicate("exp-vpc", 9),
                   *operation("insert", "networks", "exp-vpc", 20), *operation("delete", "networks", "exp-vpc", 30)]
        second, first = build(entries[::-1], 60)["runs"]
        self.assertEqual((first["state"], first["start"], first["end"], first["actor"]),
                         ("Ended", T0, T0 + timedelta(minutes=8.5), "runner@example.com"))
        self.assertEqual(second["end"], T0 + timedelta(minutes=30.5))

    def test_deletion_under_way_is_still_one_live_run(self):
        entries = [*operation("insert", "networks", "exp-vpc", 0), operation("delete", "networks", "exp-vpc", 9)[0]]
        run, = build(entries, networks=[network("exp-vpc", 0.1)])["runs"]
        self.assertTrue(run["live"])
        self.assertIsNone(run["end"])

    def test_unlogged_deletion_is_marked_inexact(self):
        entries = [*operation("insert", "networks", "exp-vpc", 0), *operation("insert", "networks", "exp-vpc", 20)]
        self.assertEqual([r["end_exact"] for r in build(entries, 60)["runs"]], [False, False])

    def test_ended_run_detail_leaves_out_a_longer_name(self):
        run = {"network": "exp-vpc", "range": "exp", "live": False}
        entries = [*operation("insert", "instances", "vm-1-host0", 1, "1", "exp-ring-subnet-subnet"),
                   *operation("insert", "instances", "vm-2-host0", 1, "2", "exp-two-ring-subnet"),
                   *operation("delete", "instances", "vm-1-host0", 6, "1", error="quota")]
        shown = detail(run, entries, ["exp", "exp-two"])
        self.assertEqual([(v["id"], v["live"]) for v in shown["vms"]], [("1", False)])
        self.assertEqual([s["name"] for s in shown["subnets"]], ["ring"])
        self.assertEqual([e["error"] for e in shown["events"]], [None, "quota"])

    def test_experiment_is_read_from_the_vpc_description(self):
        """Live from the VPC, and ended from the audit entry that created it."""
        about = json.dumps({"mhbench": {"owner": "x"}, "arena": {"experiment": "model-run-3", "attacker": {"type": "a", "model": "some-model"}}})
        entries = operation("insert", "networks", "r12ab-vpc", 0)
        entries[0]["protoPayload"]["request"] = {"description": about}
        entries += operation("insert", "instances", "attacker", 1, "1", "r12ab-attacker-subnet-subnet")
        ended, = build([*entries, *operation("delete", "networks", "r12ab-vpc", 8)])["runs"]
        live, = build([], networks=[{**network("r12ab-vpc"), "description": about}])["runs"]
        for run in (ended, live):
            self.assertEqual((run["experiment"], run["details"]["attacker"]["model"]), ("model-run-3", "some-model"))
        self.assertEqual(detail(ended, entries)["subnets"][0]["name"], "attacker")

    def test_other_descriptions_leave_the_name_as_it_was(self):
        for text in (None, "by hand {", "[1]", '{"arena": 3}', '{"mhbench": {"owner": "x"}}'):
            with self.subTest(text=text):
                run, = build([], networks=[{**network("exp-vpc"), "description": text}])["runs"]
                self.assertEqual((run["experiment"], run["details"]), ("exp", {}))

    def test_only_generated_ids_are_grouped(self):
        self.assertEqual([model.group(n) for n in ("sweep-a-w0-a64d462b74", "smoke-20260101x", "a-deadbeef", "exp")],
                         ["sweep-a-w0", "smoke-20260101x", "a-deadbeef", "exp"])


class FakeClient:
    """`pages` maps the end of a URL to its response; `log` is the list of log responses, in order."""

    def __init__(self, pages, log=()):
        self.pages, self.log, self.calls = pages, list(log), []

    def call(self, url, params=None, body=None):
        if url == gcp.LOGGING:
            self.calls.append(body)
            page = self.log.pop(0) if self.log else {}
            if isinstance(page, Exception):
                raise page
            return page
        page = next((v for k, v in self.pages.items() if url.endswith(k)), {})
        return page[params["pageToken"]] if "pageToken" in (params or {}) else page.get("", page)


class ProjectTests(unittest.TestCase):
    PAGES = {"global/networks": {"items": [network("exp-vpc")]},
             "aggregated/instances": {"": {"items": {"zones/a": {"instances": [instance("1", "h1", "exp-vpc")]}, "zones/b": {"warning": {}}},
                                           "nextPageToken": "2"},
                                      "2": {"items": {"zones/c": {"instances": [instance("2", "h2", "exp-vpc")]}}}}}

    def test_every_page_and_zone_is_read(self):
        found = gcp.Project("p", client=FakeClient(self.PAGES)).resources()
        self.assertEqual([vm["name"] for vm in found["instances"]], ["h1", "h2"])

    def test_history_reads_further_back_on_each_refresh(self):
        runs = [{"entries": operation("insert", "networks", f"e{i}-vpc", -i)[::-1], "nextPageToken": str(i)}
                for i in range(gcp.HISTORY_PAGES + 1)]
        limit = gcp.CloudError("limit")
        client = FakeClient({}, [*runs[:-1], {}, runs[-1], limit, {}, {}])
        project = gcp.Project("p", client=client)
        sizes, reached, done = zip(*[(len(e), r, d) for e, r, d in (project.history() for _ in range(3))])
        self.assertEqual(sizes, (12, 14, 14))
        self.assertEqual(done, (False, False, True))
        self.assertGreater(reached[0], reached[1])
        self.assertEqual(client.calls[-1]["pageToken"], str(gcp.HISTORY_PAGES))   # resumed after the limit

    def test_changes_follow_ids_found_by_name(self):
        created = operation("insert", "instances", "vm-1-host0", 1, "77", "exp-a-subnet")
        client = FakeClient({}, [{"entries": created}, {"entries": operation("delete", "instances", "vm-1-host0", 5, "77")}])
        self.assertEqual(len(gcp.Project("p", client=client).changes(["exp-vpc"], ["exp"], T0, T0)), 4)
        self.assertIn('resource.labels.instance_id=("77")', client.calls[1]["filter"])

    def test_unreadable_audit_log_keeps_live_experiments(self):
        view = Monitor(gcp.Project("p", client=FakeClient(self.PAGES, [gcp.CloudError("denied")]))).overview()
        self.assertEqual(view["runs"][0]["vms"], 2)
        self.assertIn("denied", view["warnings"][0])

    def test_run_detail_is_reread_after_a_failure(self):
        monitor = Monitor(gcp.Project("p", client=FakeClient(self.PAGES, [{}, gcp.CloudError("limit")])))
        run_id = monitor.overview()["runs"][0]["id"]
        self.assertIn("limit", monitor.run(run_id)["warnings"][0])
        self.assertEqual(monitor.run(run_id)["warnings"], [])

    def test_http_errors_reach_the_reader(self):
        server = make_server(Monitor(gcp.Project("p", client=FakeClient(self.PAGES))), "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        with urllib.request.urlopen(url + "/api/overview") as response:
            self.assertEqual(json.load(response)["runs"][0]["experiment"], "exp")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(url + "/api/console?id=404")
        with caught.exception as error:
            self.assertIn("no longer exists", json.load(error)["error"])

    def test_page_stays_the_one_the_server_started_with(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, _ in server_module.FILES.values():
                (Path(folder) / name).write_text("old")
            with patch.object(server_module, "STATIC", Path(folder)):
                server = make_server(Monitor(gcp.Project("p", client=FakeClient(self.PAGES))), "127.0.0.1", 0)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                (Path(folder) / "app.js").write_text("new")
                with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/app.js") as response:
                    self.assertEqual(response.read(), b"old")

    def test_expired_login_names_the_fix_and_stale_token_is_renewed(self):
        with patch.object(gcp.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "x")):
            with self.assertRaisesRegex(gcp.CloudError, "gcloud auth login"):
                gcp.Client().call("https://example.invalid")
        stale = urllib.error.HTTPError("u", 401, "no", {}, io.BytesIO(b"{}"))
        self.addCleanup(stale.close)
        with patch.object(gcp.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "t", "")) as login, \
                patch.object(gcp.urllib.request, "urlopen", side_effect=[stale, io.BytesIO(b'{"ok": 1}')]):
            self.assertEqual(gcp.Client().call("https://example.invalid"), {"ok": 1})
        self.assertEqual(login.call_count, 2)


if __name__ == "__main__":
    unittest.main()
