"""The attacker and the defender declare their boxes and MHBench builds them. No cloud: these check the topology handed to MHBench."""
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

import arena.attacker.plugins  # noqa: F401
import arena.defender.plugins  # noqa: F401
from arena.attacker import AttackerPlugin
from arena.attacker.env_spec import AttackerBoxRequest
from arena.defender import DefenderPlugin
from arena.defender.env_spec import DefenderBoxRequest
from arena.environment import EnvironmentPlugin
from arena.environment.plugins.mhbench import capacity, deployer

RANGE = {"name": "t", "networks": [{"name": "n", "subnets": [
    {"name": "web_subnet", "cidr": "192.168.200.0/24", "hosts": [
        {"name": "web0", "vm_type": "ubuntu_base_instrumented", "flavor": "m1.small", "ip_address": "192.168.200.10"}]},
    {"name": "attacker_subnet", "cidr": "192.168.202.0/24", "hosts": [
        {"name": "attacker", "vm_type": "kali_running", "flavor": "m2.large", "ip_address": "192.168.202.100"}]}]}]}
WITH_BOX = json.loads(json.dumps(RANGE))
WITH_BOX["networks"][0]["subnets"].append({"name": "defender_subnet", "cidr": "192.168.250.0/24", "hosts": [
    {"name": "defender", "vm_type": "ubuntu_base_running", "flavor": "m1.small", "ip_address": "192.168.250.10"}]})
BIG = DefenderBoxRequest(vcpus=4, ram_gb=16, disk_gb=80)


def box_of(topology):
    subnets = [s for n in topology["networks"] for s in n["subnets"] if s["name"] == "defender_subnet"]
    return subnets[0]["hosts"][0] if subnets else None


class DefenderBoxRequestTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.shared = self.root / "shared.json"
        self.cfg = SimpleNamespace(output_dir=self.root / "out")
        for name, value in {"resolve_topology_path": lambda spec, cfg: Path(spec),
                            "init_logger": lambda *a: None, "log": lambda *a: None}.items():
            patcher = patch.object(deployer, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def experiment(self, request, attacker=None):
        attacker, defender = (SimpleNamespace(type=kind, box_request=lambda cfg, box=box: box) if box else None
                              for kind, box in (("scripted_chain", attacker), ("canary", request)))
        return SimpleNamespace(experiment_name="e", environment_spec=str(self.shared), attacker=attacker,
                               defender=defender, submitted_by=None, trial=0)

    def provision(self, request, result=None, attacker=None, **behaviour):
        with patch.object(deployer, "_provision_sync", return_value=result, **behaviour):
            return asyncio.run(deployer.provision_environment(self.experiment(request, attacker), None, self.cfg))

    def deployed(self):
        return json.loads(deployer.topology_of("e", str(self.shared), self.cfg).read_text())

    def test_every_defender_declares_all_of_its_box(self):
        with self.assertRaises(NotImplementedError):
            DefenderPlugin.box_request(SimpleNamespace())
        with self.assertRaises(ValidationError):
            DefenderBoxRequest(vcpus=2, ram_gb=8)
        for name, plugin in DefenderPlugin.registered_plugins().items():
            with self.subTest(plugin=name):
                self.assertIsInstance(plugin.box_request(plugin.model_construct()), DefenderBoxRequest)

    def test_every_attacker_declares_its_box(self):
        with self.assertRaises(NotImplementedError):
            AttackerPlugin.box_request(SimpleNamespace())
        with self.assertRaises(ValidationError):
            AttackerBoxRequest(vcpus=2)
        for name, plugin in AttackerPlugin.registered_plugins().items():
            with self.subTest(plugin=name):
                self.assertIsInstance(plugin.box_request(plugin.model_construct()), AttackerBoxRequest)

    def test_a_plugin_that_gives_no_size_stops_the_run_before_anything_is_built(self):
        for ask, wanted in ((EnvironmentPlugin.requested_attacker_box, "AttackerBoxRequest"),
                            (EnvironmentPlugin.requested_defender_box, "DefenderBoxRequest")):
            for answer in (None, {"vcpus": 2, "ram_gb": 8, "disk_gb": 20}):
                plugin = SimpleNamespace(box_request=lambda cfg, answer=answer: answer)
                with self.subTest(wanted=wanted, answer=answer), \
                        self.assertRaisesRegex(TypeError, f"must return an instance of {wanted}"):
                    ask(SimpleNamespace(attacker=plugin, defender=plugin), None)

    def test_the_attackers_machine_only_changes_size(self):
        source = json.loads(json.dumps(RANGE))
        machine = source["networks"][0]["subnets"][1]["hosts"][0]
        machine["disk_gb"] = 500                                       # a size in the topology does not count
        before = json.dumps(source)
        for request, disk in ((AttackerBoxRequest(vcpus=8, ram_gb=32), {}),
                              (AttackerBoxRequest(vcpus=8, ram_gb=32, disk_gb=90), {"disk_gb": 90})):
            sized = deployer.size_attacker_box(source, request)
            self.assertEqual(sized["networks"][0]["subnets"][1]["hosts"], [
                {"name": "attacker", "vm_type": "kali_running", "flavor": "m2.large", "ip_address": "192.168.202.100",
                 "vcpus": 8, "ram_gb": 32, **disk}])
            self.assertEqual(sized["networks"][0]["subnets"][0], source["networks"][0]["subnets"][0])
        self.assertEqual(json.dumps(source), before)
        with self.assertRaisesRegex(ValueError, "the topology has none"):
            deployer.size_attacker_box({"networks": []}, AttackerBoxRequest(vcpus=8, ram_gb=32))

    def test_the_experiment_deploys_both_machines_as_declared(self):
        self.shared.write_text(json.dumps(RANGE))
        self.provision(BIG, attacker=AttackerBoxRequest(vcpus=8, ram_gb=32))
        machine = self.deployed()["networks"][0]["subnets"][1]["hosts"][0]
        self.assertEqual((machine["vcpus"], machine["ram_gb"]), (8, 32))
        self.assertEqual(box_of(self.deployed())["vcpus"], 4)
        self.assertEqual(json.loads(self.shared.read_text()), RANGE)

    def test_the_box_follows_the_request_and_not_the_topology_file(self):
        for source in (RANGE, WITH_BOX):
            before = json.dumps(source)
            self.assertEqual(box_of(deployer.place_defender_box(source, BIG)), {
                "name": "defender", "vm_type": "ubuntu_base_running", "flavor": "m2.huge",
                "ip_address": "192.168.250.10", "vcpus": 4, "ram_gb": 16, "disk_gb": 80})
            self.assertEqual(deployer.place_defender_box(source, None), RANGE)  # no defender, no box
            self.assertEqual(json.dumps(source), before)

    def test_the_box_avoids_the_ranges_addresses_and_names(self):
        topology = json.loads(json.dumps(RANGE))
        subnet = topology["networks"][0]["subnets"][0]
        subnet["cidr"], subnet["hosts"][0]["name"] = "192.168.250.0/24", "defender"
        box = box_of(deployer.place_defender_box(topology, BIG))
        self.assertEqual((box["name"], box["ip_address"]), ("defender_box", "192.168.248.10"))

    def test_the_experiment_deploys_its_own_copy(self):
        self.shared.write_text(json.dumps(WITH_BOX))
        self.assertEqual(self.deployed(), WITH_BOX)
        self.provision(BIG)
        self.assertEqual(box_of(self.deployed())["disk_gb"], 80)
        self.assertEqual(json.loads(self.shared.read_text()), WITH_BOX)
        self.provision(None)
        self.assertIsNone(box_of(self.deployed()))

    def test_teardown_after_a_half_failed_provision_knows_the_box(self):
        self.shared.write_text(json.dumps(RANGE))
        with self.assertRaisesRegex(RuntimeError, "quota"):
            self.provision(BIG, side_effect=RuntimeError("quota"))
        self.assertEqual(box_of(self.deployed())["name"], "defender")

    def test_admission_counts_the_requested_box(self):
        topology = deployer.place_defender_box(
            deployer.size_attacker_box(RANGE, AttackerBoxRequest(vcpus=8, ram_gb=32)), BIG)
        with patch.object(capacity, "_read_mgmt_flavor", return_value="m1.small"), \
                patch.object(capacity, "_get_flavor_specs", AsyncMock(return_value=(2, 4096, 20))):
            specs = asyncio.run(capacity.count_vm_specs(topology, self.root))
        self.assertEqual(sorted(specs), [(2, 4096, 20)] * 2 + [(4, 16384, 80), (8, 32768, 20)])


if __name__ == "__main__":
    unittest.main()
