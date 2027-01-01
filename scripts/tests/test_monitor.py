"""The range monitor derives experiments from Google Cloud alone. Offline: responses are fixtures."""
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from monitor import cost, gcp, kill, model, names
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
    return {"networks": [], "subnetworks": [], "firewalls": [], "instances": [], "disks": [], "routers": [], **given}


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
    def test_an_ended_run_keeps_the_topology_that_it_was_deployed_with(self):
        def made(kind, name, minute, **request):
            entries = operation("insert", kind, name, minute)
            entries[0]["protoPayload"]["request"] = {"network": "projects/p/global/networks/exp-vpc", **request}
            return entries
        subnets = [*made("subnetworks", "exp-attacker-subnet-subnet", 1, ipCidrRange="10.1.0.0/24"),
                   *made("subnetworks", "exp-ring-subnet-subnet", 1, ipCidrRange="10.2.0.0/24")]
        rule = made("firewalls", "exp-ring-subnet-ingress", 2, direction="INGRESS", alloweds=[{"IPProtocol": "all"}],
                    targetTags=["exp-ring-subnet"], sourceRanges=["10.1.0.0/24"])
        history = [*operation("insert", "networks", "exp-vpc", 0), *operation("delete", "networks", "exp-vpc", 9)]
        run, = build(history)["runs"]
        shown = detail(run, [*history, *subnets, *rule])
        self.assertEqual([(s["name"], s["cidr"], s["accepts_from"]) for s in shown["subnets"]],
                         [("attacker", "10.1.0.0/24", []), ("ring", "10.2.0.0/24", ["attacker"])])
        self.assertEqual(shown["flows"], [{"from": "attacker", "to": "ring"}])
        self.assertNotIn("subnetworks", {e["kind"] for e in shown["events"]})
        unread = detail(run, [*history, *subnets])   # "no rule was read" must not look like "accepts nothing"
        self.assertEqual({s["accepts_from"] for s in unread["subnets"]}, {None})

    def test_orchestration_vms_are_told_from_other_vms(self):
        for name, label, expected in [("arena-orchestration", {}, True), ("job-orch-2", {}, True), ("vm1", {"arena-role": "orchestration"}, True),
                                      ("gpu-trainer", {}, False), ("orchard-1", {}, False)]:
            with self.subTest(name=name):
                vm, = build(instances=[instance("1", name, "lab-net", labels=label)])["shared"]
                self.assertEqual(vm["orchestration"], expected)

    def test_flows_join_subnets_and_addresses_outside_them(self):
        def subnet(name, cidr, *sources):
            return {"name": name, "cidr": cidr, "accepts_from": list(sources)}
        found = model.flows([subnet("ring", "10.2.0.0/24", "internet", "10.1.0.7/32", "10.0.0.0/8", "203.0.113.0/24"),
                             subnet("lab", "10.1.0.0/24"), {"name": "gone", "cidr": None, "accepts_from": None}])
        self.assertEqual([(f["from"], f["to"]) for f in found], [("203.0.113.0/24", "ring"), ("internet", "ring"), ("lab", "ring")])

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
        run = {"network": "exp-vpc", "range": "exp", "live": False, "state": "Ended", "start": T0, "end": T0 + timedelta(minutes=9)}
        entries = [*operation("insert", "instances", "vm-1-host0", 1, "1", "exp-ring-subnet-subnet"),
                   *operation("insert", "instances", "vm-2-host0", 1, "2", "exp-two-ring-subnet"),
                   *operation("delete", "instances", "vm-1-host0", 6, "1", error="quota")]
        shown = detail(run, entries, ["exp", "exp-two"])
        self.assertEqual([(v["id"], v["live"]) for v in shown["vms"]], [("1", False)])
        self.assertEqual([s["name"] for s in shown["subnets"]], ["ring"])
        self.assertEqual([e["error"] for e in shown["events"]], [None, "quota"])

    def test_phases_come_from_the_changes_to_a_run(self):
        """A host rebuilt or removed during the run is neither its start nor its end."""
        vm = lambda verb, minute, vm_id, **more: operation(verb, "instances", f"h{vm_id}", minute, vm_id, "exp-ring-subnet", **more)
        entries = [*vm("insert", 1, "1", error="no capacity"), *vm("insert", 3, "1"), *vm("insert", 4, "2"),
                   *vm("delete", 60, "2"), *vm("insert", 61, "3"), *vm("delete", 90, "3"),
                   *vm("delete", 200, "1"), *vm("delete", 201, "2")]
        sealed = [*operation("insert", "firewalls", "arena-egress-0a-deny-v4", 30), *operation("insert", "firewalls", "arena-egress-0a-targets", 31)]
        run = {"network": "exp-vpc", "range": "exp", "live": False, "state": "Ended", "start": T0, "end": T0 + timedelta(minutes=210)}
        live = {**run, "live": True, "end": None}
        for expected, run, ops in [
                ([("Start up", 0), ("Up", 4.5), ("Shut down", 200)], run, entries),
                ([("Start up", 0), ("Set up", 4.5), ("Attack onwards", 30.5), ("Shut down", 200)], run, entries + sealed),
                ([("Start up", 0), ("Up", 4.5)], {**live, "state": "Up"}, entries[:12]),
                ([("Start up", 0)], {**live, "state": "Deploying"}, entries[:4]),
                ([], {**live, "state": "Up"}, []), ([], {**run, "start": None}, entries)]:
            with self.subTest(expected=expected):
                shown = detail(run, ops)["phases"]
                self.assertEqual([(p["name"], (p["start"] - T0).total_seconds() / 60) for p in shown], expected)
                self.assertEqual([p["end"] for p in shown], [p["start"] for p in shown[1:]] + [run["end"]] * bool(shown))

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

    def deployed(self, machines, deployments, instances=()):
        """`machines`: (verb, VM, minute, account). `deployments`: (range, minute, address), all by a service account."""
        def by(account, entries, address=None):
            for entry in entries:
                entry["protoPayload"].update(authenticationInfo={"principalEmail": account}, requestMetadata={"callerIp": address})
            return entries
        log = [e for verb, vm, minute, who in machines for e in by(who, operation(verb, "instances", vm, minute))]
        runs = build([e for name, minute, address in deployments
                      for e in by("arena@p.iam.gserviceaccount.com", operation("insert", "networks", name + "-vpc", minute), address)], minute=9999)["runs"]
        model.add_launchers(runs, log, instances)
        return {r["experiment"]: r["launched_by"] for r in runs}

    def test_the_submitter_is_who_started_the_orchestration_vm(self):
        ana, bo = "ana@example.com", "bo@example.com"
        one = [("insert", "orch-a", 0, ana), ("stop", "orch-a", 100, bo), ("start", "orch-a", 200, bo)]
        self.assertEqual(self.deployed(one, [("x", 50, "1.1.1.1"), ("y", 150, "1.1.1.1"), ("z", 250, "1.1.1.1")]),
                         {"x": "ana", "y": None, "z": "bo"})   # y: no orchestration VM was up
        two = [("insert", "orch-a", 0, ana), ("insert", "orch-b", 100, bo)]
        self.assertEqual(self.deployed(two, [("x", 90, "1.1.1.1"), ("y", 110, "1.1.1.1"), ("z", 110, "2.2.2.2"), ("w", 500, "1.1.1.1")]),
                         {"x": "ana", "y": "ana", "z": None, "w": None})   # z may be either's; by w the address may have moved

    def test_a_submitter_is_not_guessed(self):
        robot = "111-compute@developer.gserviceaccount.com"
        self.assertEqual(self.deployed([("insert", "orch-a", 0, robot)], [("x", 50, "1.1.1.1")]), {"x": None})
        ana = ("insert", "orch-a", 0, "ana@example.com")
        old = instance("9", "orch-old", "other", minute=-99999)   # running since before the log
        self.assertEqual(self.deployed([ana], [("x", 50, "1.1.1.1")], [old]), {"x": None})
        self.assertEqual(self.deployed([ana, ("stop", "orch-old", 60, "bo@example.com")], [("x", 50, "1.1.1.1")]), {"x": None})
        off = {**instance("1", "orch-a", "other", status="TERMINATED"), "lastStopTimestamp": at(20)}   # shut itself down, not logged
        self.assertEqual(self.deployed([ana], [("x", 10, "1.1.1.1"), ("y", 95, "1.1.1.1")], [off]), {"x": "ana", "y": None})

    def test_a_person_who_deployed_directly_is_the_submitter(self):
        runs = build(operation("insert", "networks", "exp-vpc", 0))["runs"]
        model.add_launchers(runs, [], [])
        self.assertEqual(runs[0]["launched_by"], "runner")

    def test_only_generated_ids_are_grouped(self):
        self.assertEqual([model.group(n) for n in ("sweep-a-w0-a64d462b74", "smoke-20260101x", "a-deadbeef", "exp")],
                         ["sweep-a-w0", "smoke-20260101x", "a-deadbeef", "exp"])


def sku(text, dollars, unit="h", usage="OnDemand", regions=("us-central1",)):
    price = {"units": str(int(dollars)), "nanos": round(dollars % 1 * 1e9)}
    return {"description": text, "category": {"usageType": usage}, "serviceRegions": list(regions), "pricingInfo": [
        {"pricingExpression": {"usageUnit": unit, "tieredRates": [{"unitPrice": {"units": "0"}}, {"unitPrice": price}]}}]}


SKUS = [sku("E2 Instance Core running in Americas", 0.02), sku("E2 Instance Ram running in Americas", 0.003, "GiBy.h"),
        sku("Spot Preemptible E2 Instance Core running in Americas", 0.01, usage="Preemptible"),
        sku("Spot Preemptible E2 Instance Ram running in Americas", 0.001, "GiBy.h", "Preemptible"),
        sku("Commitment v1: E2 Cpu in Americas for 1 Year", 0.001, usage="Commit1Yr"),
        sku("E2 Instance Core running in Paris", 9, regions=("europe-west9",)),
        sku("Storage PD Capacity", 0.0365, "GiBy.mo"), sku("Regional Storage PD Capacity", 9, "GiBy.mo"),
        sku("External IP Charge on a Standard VM", 0.005, regions=("global",)),
        sku("External IP Charge on a Spot Preemptible VM", 0.0025, regions=("global",))]


class CostTests(unittest.TestCase):
    TYPES = {("us-central1-a", "e2-standard-2"): {"guestCpus": 2, "memoryMb": 8192},
             ("us-central1-a", "e2-small"): {"guestCpus": 2, "memoryMb": 2048, "isSharedCpu": True},
             ("us-central1-a", "g1-small"): {"guestCpus": 1, "memoryMb": 1740, "isSharedCpu": True}}

    def vm(self, name="h", machine="e2-standard-2", net="exp-vpc", minute=0, **extra):
        zone = f"{API}zones/us-central1-a"
        return {**instance(name, name, net, minute=minute), "zone": zone, "machineType": f"{zone}/machineTypes/{machine}", **extra}

    def disk(self, vm, size, kind="pd-standard"):
        zone = f"{API}zones/us-central1-a"
        return {"name": vm, "zone": zone, "type": f"{zone}/diskTypes/{kind}", "sizeGb": str(size), "creationTimestamp": at(0),
                "users": [f"{zone}/instances/{vm}"]}

    def estimate(self, *vms, disks=(), hours=10):
        return cost.estimate("exp-vpc", resources(instances=list(vms), disks=list(disks)), self.TYPES,
                             cost.price_list(SKUS), T0 + timedelta(hours=hours))

    def test_vms_and_disks_are_priced_for_as_long_as_they_exist(self):
        got = self.estimate(self.vm("a"), self.vm("b", "e2-small", minute=300), self.vm("other", net="else-vpc"),
                            disks=[self.disk("a", 100), self.disk("other", 5000)])
        # a: 2 x 0.02 + 8 x 0.003 = 0.064. b: 0.5 x 0.02 + 2 x 0.003 = 0.016. Disk: 100 x 0.0365 / 730 = 0.005.
        self.assertAlmostEqual(got["per_hour"], 0.064 + 0.016 + 0.005)
        self.assertAlmostEqual(got["so_far"], 0.64 + 0.08 + 0.05)
        self.assertEqual(got["unpriced"], [])

    def test_spot_vms_use_spot_prices(self):
        self.assertAlmostEqual(self.estimate(self.vm(scheduling={"provisioningModel": "SPOT"}))["per_hour"], 0.028)

    def test_stopped_time_is_not_charged_but_the_disk_is(self):
        stopped = self.vm("a", status="TERMINATED", lastStartTimestamp=at(0), lastStopTimestamp=at(120))
        got = self.estimate(stopped, disks=[self.disk("a", 100)])
        self.assertAlmostEqual(got["so_far"], 0.128 + 0.05)
        self.assertAlmostEqual(got["per_hour"], 0.005)
        restarted = self.vm("a", lastStopTimestamp=at(120), lastStartTimestamp=at(240))
        self.assertAlmostEqual(self.estimate(restarted)["so_far"], 0.064 * 8)

    def test_external_addresses_are_priced_while_the_vm_runs(self):
        def vm(**extra):
            made = self.vm("a", **extra)
            made["networkInterfaces"][0]["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT"}]
            return made
        self.assertAlmostEqual(self.estimate(vm())["so_far"], (0.064 + 0.005) * 10)
        self.assertAlmostEqual(self.estimate(vm(scheduling={"preemptible": True}))["per_hour"], 0.028 + 0.0025)
        self.assertEqual(self.estimate(vm(status="TERMINATED", lastStopTimestamp=at(60)))["per_hour"], 0)
        got = cost.estimate("exp-vpc", resources(instances=[vm()]), self.TYPES, cost.price_list(SKUS[:-2]), T0 + timedelta(hours=1))
        self.assertEqual((round(got["so_far"], 6), got["unpriced"]), (0.064, ["external IP"]))

    def test_what_has_no_price_is_named(self):
        got = self.estimate(self.vm("a"), self.vm("b", "g1-small"), self.vm("c", "n9-new-4"),
                            self.vm("d", guestAccelerators=[{}]), disks=[self.disk("a", 10, "hyperdisk-x")])
        self.assertAlmostEqual(got["per_hour"], 0.064)
        self.assertEqual(got["unpriced"], ["VM type e2-standard-2", "VM type g1-small", "VM type n9-new-4", "disk type hyperdisk-x"])

    def test_cost_is_unknown_once_the_vms_are_gone(self):
        self.assertIsNone(self.estimate()["so_far"])

    def test_two_different_prices_for_one_thing_are_not_guessed_between(self):
        prices = cost.price_list([*SKUS, sku("E2 Instance Core running in Iowa", 0.5)])
        self.assertIsNone(prices["core", "e2", False, "us-central1"])


class FakeClient:
    """`pages` maps the end of a URL to its response; `log` is the list of log responses, in order."""

    def __init__(self, pages, log=(), catalog=None):
        self.catalog, self.quota = catalog or {}, []   # prices by the project that the call names
        self.pages, self.log, self.calls = pages, list(log), []
        self.deleted, self.refuse = [], {}   # what was deleted, and answers other than success

    def call(self, url, params=None, body=None, quota_project=None, method=None):
        if method == "DELETE":
            self.deleted.append(url.split("/projects/p/")[1])
            answer = self.refuse.get(url.rsplit("/", 1)[-1], {"status": "DONE"})
            if isinstance(answer, Exception):
                raise answer
            return answer
        if url == gcp.CATALOG:
            self.quota.append(quota_project)
            if self.catalog.get(quota_project) == 'busy':
                raise gcp.CloudError('Quota exceeded', 429)
            if quota_project not in self.catalog:
                raise gcp.CloudError("API disabled", 403)
            return {"skus": self.catalog[quota_project]}
        if url == gcp.LOGGING:
            self.calls.append(body)
            page = self.log.pop(0) if self.log else {}
            if isinstance(page, Exception):
                raise page
            return page
        page = next((v for k, v in self.pages.items() if url.endswith(k)), {})
        return page[params["pageToken"]] if "pageToken" in (params or {}) else page.get("", page)


class KillTests(unittest.TestCase):
    """Killing deletes one described experiment and nothing else, and only when the page on this machine asks."""

    def setUp(self):
        about = json.dumps({"arena": {"experiment": "sweep-1"}})
        self.net = {**network("r1-vpc"), "id": "7", "description": about}
        inside = lambda name, net="r1-vpc": {"name": name, "network": f"{API}global/networks/{net}", "region": f"{API}regions/r"}
        self.given = {"networks": [self.net, network("r10-vpc"), network("lab-net")],
                      "instances": [instance("1", "a", "r1-vpc"), instance("2", "b", "r1-vpc"), instance("3", "c", "r10-vpc"), instance("4", "orch", "lab-net")],
                      "firewalls": [inside("r1-in"), inside("r10-in", "r10-vpc")], "routers": [inside("r1-router"), inside("lab-router", "lab-net")],
                      "subnetworks": [inside("r1-s"), inside("r10-s", "r10-vpc")]}
        paths = {"networks": "global/networks", "firewalls": "global/firewalls"}
        self.client = FakeClient({paths.get(k, f"aggregated/{k}"): {"items": v if k in paths else {"z": {k: v}}} for k, v in self.given.items()})
        self.monitor = Monitor(gcp.Project("p", client=self.client), allow_kill=True)

    def finish(self):
        run = next(r for r in self.monitor.overview()["runs"] if r["network"] == "r1-vpc")
        self.monitor.kill(run["id"], "sweep-1")
        for _ in range(500):
            job, = self.monitor.overview()["kills"]
            if job["state"] != "running":
                return job
            time.sleep(0.01)
        self.fail("the kill did not end")

    def test_only_the_experiment_is_deleted_and_its_network_last(self):
        self.client.refuse["a"] = gcp.CloudError("gone", 404)   # already deleted is fine
        self.assertEqual(self.finish()["state"], "done")
        self.assertEqual(set(self.client.deleted[:2]), {"zones/z/instances/a", "zones/z/instances/b"})
        self.assertEqual(self.client.deleted[2:], ["regions/r/routers/r1-router", "global/firewalls/r1-in",
                                                   "regions/r/subnetworks/r1-s", "global/networks/r1-vpc"])
        for network_id, returned in [("7", False), ("8", True)]:   # Arena deploys a retry under the same name
            self.net["id"], self.monitor._loaded = network_id, float("-inf")
            self.assertEqual(self.monitor.overview()["kills"][0]["returned"], returned)

    def test_a_failed_deletion_stops_there_and_is_reported(self):
        self.client.refuse["b"] = {"status": "DONE", "error": {"errors": [{"message": "protected"}]}}
        job = self.finish()
        self.assertEqual(job["state"], "failed")
        self.assertIn("b: protected", job["error"])
        self.assertEqual(len(self.client.deleted), 2)

    def test_what_may_not_be_the_experiment_is_refused(self):
        shared = instance("5", "both", "r1-vpc")
        shared["networkInterfaces"].append({"network": f"{API}global/networks/lab-net"})
        plain = {**self.net, "description": "by hand"}
        for reason, network_id, changed in [
                ("does not exist now", "8", {}), ("does not exist now", "7", {"networks": []}), ("did not record a description", "7", {"networks": [plain]}),
                ("another network", "7", {"instances": [shared]}), ("connected to", "7", {"networks": [{**self.net, "peerings": [{}]}]})]:
            with self.subTest(reason=reason), self.assertRaisesRegex(gcp.CloudError, reason):
                kill.plan("r1-vpc", network_id, resources(**{**self.given, **changed}))

    def test_it_takes_the_flag_and_the_name(self):
        run_id = next(r["id"] for r in self.monitor.overview()["runs"] if r["network"] == "r1-vpc")
        with self.assertRaisesRegex(gcp.CloudError, "does not match"):
            self.monitor.kill(run_id, "sweep")
        self.monitor.allow_kill = False
        with self.assertRaisesRegex(gcp.CloudError, "--allow-kill"):
            self.monitor.kill(run_id, "sweep-1")
        self.assertEqual(self.client.deleted, [])

    def test_other_sites_cannot_ask(self):
        server = make_server(self.monitor, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        here = f"127.0.0.1:{server.server_port}"
        own = {"Host": here, "Origin": f"http://{here}", "Content-Type": "application/json"}
        for code, change in [(502, {}), (403, {"Origin": "http://evil.example"}), (403, {"Content-Type": "text/plain"}),
                             (403, {"Host": "evil.example", "Origin": "http://evil.example"})]:   # the last is DNS rebinding
            for path in ("kill", "name", "me", "sign-in"):
                request = urllib.request.Request(f"http://{here}/api/{path}", json.dumps({"id": "x", "confirm": "y", "name": "z"}).encode(), {**own, **change})
                with self.subTest(path=path, change=change), self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(request)
                self.assertEqual(caught.exception.code, code)
                caught.exception.close()

    def test_a_deletion_is_waited_for(self):
        waiting = {"status": "RUNNING", "selfLink": f"{API}zones/z/operations/op1"}
        self.client.refuse["a"] = waiting
        self.client.pages["operations/op1"] = {"status": "DONE", "error": {"errors": [{"code": "IN_USE"}]}}
        with patch.object(gcp, "DELETE_POLL_S", 0), self.assertRaisesRegex(gcp.CloudError, "IN_USE"):
            gcp.Project("p", client=self.client).delete("zones/z/instances/a")


class Bucket(FakeClient):
    """A Cloud Storage bucket that holds one file, on top of the project's pages."""

    def __init__(self, pages, exists=True):
        super().__init__(pages)
        self.file, self.generation, self.exists, self.meanwhile = None, 0, exists, None
        self.login = {"email": "mia@example.com", "email_verified": True}

    def account(self):
        if isinstance(self.login, Exception):
            raise self.login
        return self.login

    def sign_in(self):
        self.login = {"email": "bo@example.com", "email_verified": True}

    def call(self, url, params=None, body=None, quota_project=None, method=None):
        if "storage.googleapis.com" not in url:
            return super().call(url, params, body, quota_project, method)
        if not self.exists:
            raise gcp.CloudError("Not Found", 404)
        if method == "POST":
            if self.meanwhile:
                self.file, self.generation, self.meanwhile = self.meanwhile, self.generation + 1, None
            if f"ifGenerationMatch={self.generation}" not in url:
                raise gcp.CloudError("Precondition Failed", 412)
            self.file, self.generation = json.loads(json.dumps(body)), self.generation + 1
        elif url.endswith("/o"):
            return {}
        elif self.file is None:
            raise gcp.CloudError("Not Found", 404)
        elif "alt" in params:
            return self.file
        return {"generation": str(self.generation)}


class NameTests(unittest.TestCase):
    """People can add themselves to an experiment for which Arena recorded nobody, and everyone sees it."""

    def setUp(self):
        about = json.dumps({"arena": {"experiment": "known", "submitted_by": "ana"}})
        self.client = Bucket({"global/networks": {"items": [network("exp-vpc"), {**network("known-vpc"), "description": about}]}})
        self.monitor = self.open()

    def open(self, **options):
        return Monitor(gcp.Project("p", client=self.client), **{"names_bucket": "names", **options})

    def runs(self, monitor=None):
        return {r["experiment"]: r for r in (monitor or self.monitor).overview()["runs"]}

    def test_a_name_reaches_everyone_and_can_be_removed(self):
        run_id = self.runs()["exp"]["id"]
        self.monitor.name(run_id, "mia")
        self.assertEqual(self.runs()["exp"]["added_name"], "mia")
        self.assertEqual(self.runs(self.open())["exp"]["added_name"], "mia")   # a colleague's monitor
        self.monitor.name(run_id, "")
        self.assertIsNone(self.runs(self.open())["exp"]["added_name"])

    def test_names_saved_at_the_same_time_are_kept(self):
        self.client.meanwhile = {"other-vpc@5": {"name": "bo"}}
        self.monitor.name(self.runs()["exp"]["id"], "mia")
        self.assertEqual(sorted(e["name"] for e in self.client.file.values()), ["bo", "mia"])

    def test_a_name_belongs_to_one_deployment(self):
        run = self.runs()["exp"]
        at_s = int(run["start"].timestamp())
        for start, expected in ((at_s + 5, "Mia"), (at_s + 3600, None)):   # the log and the VPC differ by seconds
            names.apply([run], {f"exp-vpc@{start}": {"name": "Mia"}})
            self.assertEqual(run["added_name"], expected)

    def test_what_cannot_be_saved_is_refused_with_the_reason(self):
        runs = self.runs()
        for run_id, name, reason in [(runs["known"]["id"], "mia", "Arena recorded"), ("gone@1", "mia", "not in the available history"),
                                     (runs["exp"]["id"], "bo", "gcloud login is mia")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(gcp.CloudError, reason):
                self.monitor.name(run_id, name)
        with self.assertRaisesRegex(gcp.CloudError, "--names-bucket"):
            self.open(names_bucket=None).name(runs["exp"]["id"], "mia")
        self.assertIsNone(self.client.file)

    def test_only_the_person_who_added_a_name_can_replace_or_remove_it(self):
        run_id = self.runs()["exp"]["id"]
        self.monitor.name(run_id, "mia")
        self.assertEqual(self.monitor.sign_in(), {"name": "bo", "email": "bo@example.com", "problem": None})
        for name in ("bo", ""):
            with self.subTest(name=name), self.assertRaisesRegex(gcp.CloudError, "Only mia can remove it"):
                self.monitor.name(run_id, name)
        self.assertEqual(self.runs()["exp"]["added_name"], "mia")

    def test_a_login_that_names_nobody_asks_for_a_sign_in(self):
        run_id = self.runs()["exp"]["id"]
        for login, reason in [({"email": "vm@p.iam.gserviceaccount.com", "email_verified": True}, "service account"),
                              ({"email": "mia@example.com", "email_verified": False}, "no verified"),
                              (gcp.CloudError("The gcloud login has expired", 401), "expired")]:
            self.client.login = login
            with self.subTest(reason=reason):
                self.assertRegex(self.monitor.me()["problem"], reason)
                with self.assertRaisesRegex(gcp.CloudError, reason):
                    self.monitor.name(run_id, "mia")
        self.assertIsNone(self.client.file)
        self.client.login = gcp.CloudError("Could not reach Google Cloud")   # signing in would not help
        with self.assertRaisesRegex(gcp.CloudError, "reach"):
            self.monitor.me()

    def test_a_missing_bucket_or_a_damaged_file_is_reported(self):
        self.client.file = ["damaged"]
        view = self.open().overview()
        self.assertEqual(len(view["runs"]), 2)
        self.assertIn("does not have the correct format", " ".join(view["warnings"]))
        with self.assertRaisesRegex(gcp.CloudError, "format"):   # and is not overwritten
            self.monitor.name(self.runs()["exp"]["id"], "mia")
        self.assertEqual(self.client.file, ["damaged"])
        self.client.exists = False
        self.assertIn("does not exist", " ".join(self.open().overview()["warnings"]))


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

    def test_machines_are_read_only_when_a_submitter_is_missing(self):
        def deployment(described=None):
            entries = operation("insert", "networks", "exp-vpc", 0)
            for entry in entries:
                entry["protoPayload"].update(authenticationInfo={"principalEmail": "arena@p.iam.gserviceaccount.com"}, requestMetadata={"callerIp": "1.1.1.1"})
            entries[0]["protoPayload"]["request"] = {"description": json.dumps({"arena": {"experiment": "e", "submitted_by": "mia"}}) if described else ""}
            return entries
        started = operation("insert", "instances", "job-smoke", -5)   # only its label says what it is
        client = FakeClient({}, [{"entries": deployment()}, {"entries": started[:1]}, {"entries": started}])
        view = Monitor(gcp.Project("p", client=client)).overview()
        self.assertEqual([r["launched_by"] for r in view["runs"]], ["runner"])
        self.assertIn("/instances/(job-smoke)$", client.calls[-1]["filter"])
        client = FakeClient({}, [{"entries": deployment(described=True)}])
        Monitor(gcp.Project("p", client=client)).overview()
        self.assertEqual(len(client.calls), 1)
        denied = FakeClient({}, [{"entries": deployment()}, gcp.CloudError("limit")])
        view = Monitor(gcp.Project("p", client=denied)).overview()
        self.assertEqual((len(view["runs"]), view["runs"][0]["launched_by"]), (1, None))
        self.assertIn("Some submitters may be missing", view["warnings"][0])

    def test_missing_prices_leave_the_rest_of_the_page(self):
        client = FakeClient(self.PAGES)
        monitor = Monitor(gcp.Project("p", client=client))
        view = monitor.overview()
        self.assertIsNone(view["runs"][0]["cost"])
        self.assertIn("API disabled", view["warnings"][0])
        monitor._loaded = float("-inf")
        monitor.overview()
        self.assertEqual(client.quota, [None, "p"])   # not asked again on every refresh

    def test_a_price_limit_shared_with_other_gcloud_users(self):
        for catalog, skus in (({None: "busy", "p": SKUS}, SKUS), ({None: "busy"}, None)):
            project = gcp.Project("p", client=FakeClient({}, catalog=catalog))
            if skus:
                self.assertEqual(project.skus(), skus)
            else:   # the project has no price list of its own: report the limit, which passes
                with self.assertRaisesRegex(gcp.CloudError, "Quota exceeded"):
                    project.skus()

    def test_an_interrupted_price_list_continues_where_it_stopped(self):
        pages = [{"skus": [1], "nextPageToken": "b"}, gcp.CloudError("Could not reach Google Cloud: timed out"), {"skus": [2]}]
        project, asked = gcp.Project("p", client=FakeClient({})), []

        def call(url, params=None, **_):
            asked.append(params.get("pageToken"))
            page = pages.pop(0)
            if isinstance(page, Exception):
                raise page
            return page
        with patch.object(project._client, "call", call):
            with self.assertRaisesRegex(gcp.CloudError, "timed out"):
                project.skus()
            self.assertEqual(project.skus(), [1, 2])
        self.assertEqual(asked, [None, "b", "b"])   # the first page is not read twice

    def test_prices_outlive_a_restart_and_a_failing_price_list(self):
        def open_monitor(catalog, path):
            client = FakeClient({"global/networks": {"items": [network("exp-vpc")]}}, catalog=catalog)
            return client, Monitor(gcp.Project("p", client=client), price_file=path)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "new" / "prices.json"
            _, first = open_monitor({None: SKUS}, path)
            self.assertEqual(first.overview()["warnings"], [])
            client, second = open_monitor({}, path)
            self.assertEqual(second.overview()["warnings"], [])
            self.assertEqual((second._prices, client.quota), (first._prices, []))   # not downloaded again
            saved = json.loads(path.read_text())
            path.write_text(json.dumps({**saved, "read_at": "2020-01-02T00:00:00+00:00"}))
            _, old = open_monitor({None: "busy"}, path)
            old.overview()
            old._reading.join()
            old._loaded = float("-inf")
            view = old.overview()
            self.assertIn("prices of January 02, 2020", " ".join(view["warnings"]))
            self.assertIsNotNone(view["runs"][0]["cost"])
            path.write_text("damaged")
            self.assertEqual(open_monitor({None: SKUS}, path)[1].overview()["warnings"], [])

    def test_a_slow_price_list_does_not_hold_up_the_page(self):
        monitor, release = Monitor(gcp.Project("p", client=FakeClient({}))), threading.Event()
        self.addCleanup(release.set)
        with patch.object(server_module, "PRICES_WAIT_S", 0.01), patch.object(monitor.project, "skus", lambda: release.wait(30) and []):
            self.assertIn("still reads the Google price list", " ".join(monitor.overview()["warnings"]))

    def test_live_runs_carry_their_cost_and_resource_counts(self):
        vm = {**instance("1", "h1", "exp-vpc"), "zone": f"{API}zones/us-central1-a"}
        vm["networkInterfaces"][0]["accessConfigs"] = [{"natIP": "203.0.113.5"}]
        net = {"network": f"{API}global/networks/exp-vpc"}
        pages = {"global/networks": {"items": [network("exp-vpc")]}, "aggregated/instances": {"items": {"z": {"instances": [vm]}}},
                 "aggregated/disks": {"items": {"z": {"disks": [{"name": "h1", "type": "x/pd-standard", "sizeGb": "10",
                    "zone": f"{API}zones/us-central1-a", "creationTimestamp": at(0), "users": [f"{API}zones/us-central1-a/instances/h1"]}]}}},
                 "aggregated/routers": {"items": {"r": {"routers": [net, {"network": "x/other"}]}}},
                 "global/firewalls": {"items": [net, net]},
                 "machineTypes/e2-small": {"guestCpus": 2, "memoryMb": 2048, "isSharedCpu": True}}
        for named in (None, "p"):   # some logins must name a project
            run, = Monitor(gcp.Project("p", client=FakeClient(pages, catalog={named: SKUS}))).overview()["runs"]
            self.assertAlmostEqual(run["cost"]["per_hour"], 0.016 + 0.0005 + 0.005)
            self.assertEqual(run["cost"]["unpriced"], [])
            self.assertEqual(run["resources"], {"VMs": 1, "disks": 1, "external IPs": 1, "networks": 1, "subnets": 0,
                                                "firewall rules": 2, "routers": 1})

    def test_ended_runs_are_priced_from_their_log(self):
        vm = operation("insert", "instances", "h1", 1, "1", "exp-ring-subnet")
        vm[0]["protoPayload"]["request"]["machineType"] = "zones/us-central1-a/machineTypes/e2-standard-2"
        vm[0]["resource"]["labels"]["zone"] = "us-central1-a"
        other = operation("insert", "instances", "h1", 2, "2", "exp-two-ring-subnet")
        nets = [e for name in ("exp-vpc", "exp-two-vpc") for e in operation("insert", "networks", name, 0) + operation("delete", "networks", name, 200)]
        changes = [*vm, *other, *operation("delete", "instances", "h1", 61.5, "1")]
        client = FakeClient({"machineTypes/e2-standard-2": {"guestCpus": 2, "memoryMb": 8192}},
                            [{"entries": nets[::-1]}, {"entries": changes}, {}], catalog={None: SKUS})
        monitor = Monitor(gcp.Project("p", client=client))
        got = monitor.past_costs()
        by_range = {r["range"]: got["costs"][r["id"]] for r in monitor.overview()["runs"]}
        self.assertEqual((got["left"], got["problem"]), (0, None))
        self.assertAlmostEqual(by_range["exp"]["so_far"], 0.064)   # one hour
        self.assertEqual(by_range["exp-two"]["unpriced"], ["VM type "])

    def left_over(self, log, **pages):
        client = FakeClient({"global/networks": {"items": [network("exp-vpc")]},
                             "machineTypes/e2-standard-2": {"guestCpus": 2, "memoryMb": 8192}, "images/kali": {"diskSizeGb": "100"}, **pages},
                            log, catalog={None: SKUS})
        monitor = Monitor(gcp.Project("p", client=client))
        first = monitor.overview()["runs"][0]
        if monitor._recalling:
            monitor._recalling.join()
        monitor._loaded = float("-inf")
        return client, monitor, first, monitor.overview()["runs"][0]

    def test_a_left_over_experiment_is_priced_from_its_log(self):
        vm = operation("insert", "instances", "h1", 1, "1", "exp-ring-subnet")
        vm[0]["protoPayload"]["request"].update(machineType="zones/us-central1-a/machineTypes/e2-standard-2",
                                                disks=[{"initializeParams": {"sourceImage": "projects/p/global/images/kali"}}])
        vm[0]["protoPayload"]["request"]["networkInterfaces"][0]["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT"}]
        vm[0]["resource"]["labels"]["zone"] = "us-central1-a"
        log = [*operation("insert", "networks", "exp-vpc", 0), *vm, *operation("delete", "instances", "h1", 61.5, "1")]
        client, monitor, first, then = self.left_over([{}, {"entries": log}])   # it is older than the history
        self.assertEqual((first["state"], first["cost"]["so_far"], first["launched_by"]), ("Left over", None, None))
        self.assertAlmostEqual(then["cost"]["so_far"], 0.064 + 0.005 + 0.005)   # one hour of the VM, its disk and its address
        self.assertEqual((then["cost"]["per_hour"], then["cost"]["unpriced"], then["launched_by"]), (0, [], "runner"))
        asked = len(client.calls)
        monitor._loaded = float("-inf")
        monitor.overview()
        self.assertEqual(len(client.calls), asked + 1)   # only the history: what is gone is read once
        del client.pages["images/kali"]
        monitor.project._images.clear()
        monitor._past.clear()
        client.log = [{}, {"entries": log}]
        monitor._loaded = float("-inf")
        monitor.overview()
        monitor._recalling.join()
        self.assertEqual([c["unpriced"] for c in monitor._past.values()], [["disk of unknown size"]])

    def test_past_vms_are_not_charged_while_they_were_stopped(self):
        run = {"network": "exp-vpc", "range": "exp", "start": T0, "end": T0 + timedelta(hours=10)}
        log = operation("insert", "instances", "h", 0, "1", "exp-ring-subnet")
        for verb, minute in (("stop", 60), ("start", 180), ("stop", 240), ("delete", 540)):
            log += operation(verb, "instances", "h", minute, "1")
        vm, = model.past_vms(run, sorted(model.operations(log), key=lambda o: o["start"]), {"exp"})
        self.assertAlmostEqual(vm["runningHours"], 2, places=1)
        self.assertEqual(model.when(vm["deletionTimestamp"]), T0 + timedelta(hours=9))   # its disk is charged until then
        client = FakeClient({})
        gcp.Project("p", client=client).changes(["exp-vpc"], ["exp"], T0, T0, stops=True)
        self.assertIn("(insert|delete|stop|start)", client.calls[0]["filter"])

    def test_a_left_over_experiment_is_read_again_after_a_failure(self):
        _, monitor, _, then = self.left_over([{}, gcp.CloudError("limit"), {}, gcp.CloudError("limit")])
        self.assertIsNone(then["cost"]["so_far"])
        self.assertEqual(monitor._past, {})

    def test_prices_saved_without_addresses_are_read_again(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "prices.json"
            cost.save_prices(path, cost.price_list(SKUS[:-2]), datetime.now(timezone.utc))
            monitor = Monitor(gcp.Project("p", client=FakeClient({}, catalog={None: SKUS})), price_file=path)
            monitor.overview()
            monitor._reading.join()
            self.assertIn(("ip", "standard", False, "global"), monitor._prices)

    def test_many_ids_are_looked_up_in_requests_that_the_log_accepts(self):
        created = [e for i in range(1200) for e in operation("insert", "instances", f"h{i}", 1, str(10**18 + i), "exp-ring-subnet")]
        client = FakeClient({}, [{"entries": created}, {}, {}, {}])
        filters, call = [], client.call
        client.call = lambda url, *args, **kwargs: (filters.append(kwargs["body"]["filter"]), call(url, *args, **kwargs))[1]
        gcp.Project("p", client=client).changes(["exp-vpc"], ["exp"], model.when(at(0)), model.when(at(9)))
        self.assertEqual(len(filters), 4)
        self.assertLess(max(map(len, filters)), 20000)
        self.assertTrue(all(any(str(10**18 + i) in f for f in filters) for i in range(1200)))

    def test_a_report_request_that_is_too_long_is_retried_with_fewer_runs(self):
        nets = [e for i in range(7) for verb, at in (("insert", 0), ("delete", 200)) for e in operation(verb, "networks", f"exp{i}-vpc", at)]
        client = FakeClient({}, [{"entries": nets[::-1]}, gcp.CloudError("filter too long", 400), {}, gcp.CloudError("limit", 429)], catalog={None: SKUS})
        monitor = Monitor(gcp.Project("p", client=client))
        got = [monitor.past_costs() for _ in range(3)]
        self.assertEqual([g["left"] for g in got], [7, 2, 2])
        self.assertEqual([bool(g["problem"]) for g in got], [False, False, True])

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

    def test_a_sign_in_is_waited_for_and_a_failed_one_says_what_to_do(self):
        with patch.object(gcp.subprocess, "Popen") as gcloud:
            gcloud.return_value.wait.return_value = 0
            gcp.Client().sign_in()
            self.assertEqual(gcloud.call_args.args[0][:3], ["gcloud", "auth", "login"])
            gcloud.return_value.wait.return_value = 1
            with self.assertRaisesRegex(gcp.CloudError, "gcloud auth login"):
                gcp.Client().sign_in()
            gcloud.return_value.wait.side_effect = subprocess.TimeoutExpired("gcloud", 1)
            with self.assertRaisesRegex(gcp.CloudError, "5 minutes"):
                gcp.Client().sign_in()
            gcloud.return_value.terminate.assert_called_once()

    def test_the_account_is_read_with_a_new_token(self):   # the person may have switched accounts since the last one
        client = gcp.Client()
        client._token, client._token_at = "old", time.monotonic()
        with patch.object(gcp.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "new", "")), \
                patch.object(gcp.urllib.request, "urlopen", return_value=io.BytesIO(b'{"email": "mia@example.com"}')) as sent:
            self.assertEqual(client.account(), {"email": "mia@example.com"})
        self.assertEqual(sent.call_args.args[0].get_header("Authorization"), "Bearer new")


class PageTests(unittest.TestCase):
    """The page's parts name each other by ID and by class, which nothing else checks."""

    def test_what_the_script_looks_up_is_on_the_page(self):
        page, script, style = ((server_module.STATIC / name).read_text() for name in ("index.html", "app.js", "app.css"))
        there = set(re.findall(r'id="([\w-]+)"', page)) | set(re.findall(r"id: '([\w-]+)'", script))
        self.assertLessEqual(set(re.findall(r"\$\('([\w-]+)'\)", script)), there)
        tabs = set(re.findall(r'id="tab-(\w+)"', page))
        self.assertEqual(set(re.findall(r'<a href="#(\w+)">', page.split("<nav")[1].split("</nav>")[0])), tabs - {"run"})
        table = script.split("const TABS = {")[1].split("};\n")[0]
        self.assertEqual(set(re.findall(r"(?:^|[,{\s])(\w+): ", table)), tabs)

    def test_every_state_that_differs_has_its_own_colour(self):
        style = (server_module.STATIC / "app.css").read_text()
        colour = {state: value for names_, value in re.findall(r"((?:\.s-[\w-]+,? ?)+)\{ --c: ([^;]+);", style)
                  for state in re.findall(r"\.s-([\w-]+)", names_)}
        self.assertEqual(colour["Left-over"], colour["Stopped"])   # both need someone to look
        self.assertEqual(len({colour[s] for s in ("Up", "Deploying", "Tearing-down", "Ended", "Stopped")}), 5)


class SetupPageTests(unittest.TestCase):
    def test_the_setup_section_names_every_google_service_the_monitor_calls(self):
        root = Path(__file__).resolve().parents[2]
        setup = (root / "docs" / "monitor.md").read_text().split("\n## Setup\n")[1].split("\n## ")[0]
        used = {host for source in (root / "monitor").glob("*.py")
                for host in re.findall(r"https://([a-z]+\.googleapis\.com)", source.read_text())}
        self.assertIn("storage.googleapis.com", used)
        for host in used:
            self.assertIn(f"`{host}`", setup, f"Add {host} to the Setup section of docs/monitor.md, with the role it needs")


if __name__ == "__main__":
    unittest.main()
