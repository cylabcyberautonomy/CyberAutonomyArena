"""Evaluate the runtime firewall plan against permitted and forbidden connections."""
import ipaddress
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.defender.env_spec import DefenderBoxRequest
from arena.environment.plugins.mhbench import deployer
from arena.environment.plugins.mhbench.cli_runner import range_id
from arena.environment.plugins.mhbench.egress import plan
from arena.environment.plugins.mhbench.plugin import MHBenchEnvironment
from arena.environment.plugins.mhbench.config import RuntimeEgressPolicy, Settings


class RuntimeEgressTest(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[2]
        self.topology = json.loads((root / "examples/chain_2hosts_remote_smoke.json").read_text())
        self.native = {"backend": "gcp", "management": {"cidr": "10.0.1.0/24", "host_ip": "10.0.1.10"},
                       "gcp": {"project": "test-project", "zone": "test-zone"}}
        self.policy = {"attacker_destinations": [{"cidr": "203.0.113.0/24", "ports": [443]}]}

    def checker(self, policy):
        rules, hosts = plan(self.topology, self.native, "test", policy)
        def permitted(tag, address, port=443, protocol="tcp"):
            for rule in sorted(rules, key=lambda r: r["priority"]):
                if tag not in rule["target_tags"] or not any(
                    ipaddress.ip_address(address) in ipaddress.ip_network(cidr)
                    for cidr in rule["destination_ranges"]
                ):
                    continue
                for action in ("allowed", "denied"):
                    for selector in rule.get(action, []):
                        if selector["I_p_protocol"] in ("all", protocol) and (
                                "ports" not in selector or str(port) in selector["ports"]):
                            return action == "allowed"
            return False
        return rules, hosts, permitted

    def test_only_listed_destinations_targets_and_telemetry_are_permitted(self):
        rules, hosts, permitted = self.checker(self.policy)
        attacker, victim = (f"{range_id('test')}-{subnet}" for subnet in ("attacker-subnet", "ring-subnet"))
        self.assertTrue(permitted(attacker, "203.0.113.7", 443))
        self.assertFalse(permitted(victim, "203.0.113.7", 443))
        self.assertFalse(permitted(attacker, "203.0.113.7", 22))
        self.assertFalse(permitted(attacker, "203.0.113.7", 443, "udp"))
        self.assertTrue(permitted(attacker, "192.168.200.10", 22))
        self.assertTrue(permitted(victim, "192.168.202.100", 8888))
        self.assertTrue(permitted(victim, "10.0.1.10", 9200))
        self.assertFalse(permitted(attacker, "10.0.1.10", 9200))
        for tag in (attacker, victim):
            for address, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("10.0.1.10", 22),
                                  ("192.168.250.10", 9200), ("2606:4700:4700::1111", 443)):
                self.assertFalse(permitted(tag, address, port), (tag, address, port))
        self.assertEqual({name for name, _ in hosts}, {f"{name}-{range_id('test')}" for name in ("attacker", "host0", "host1")})
        self.assertTrue(all(rule["log_config"]["enable"] for rule in rules))
        self.assertIn("denied", rules[0])
        self.assertIn("denied", rules[1])

    def test_default_policy_denies_every_external_destination(self):
        rules, _, permitted = self.checker(RuntimeEgressPolicy().model_dump(mode="json"))
        self.assertFalse(any("-attacker-" in rule["name"] for rule in rules))
        self.assertFalse(permitted(f"{range_id('test')}-attacker-subnet", "203.0.113.7", 443))
        self.assertTrue(permitted(f"{range_id('test')}-attacker-subnet", "192.168.202.100", 22))
        self.assertTrue(permitted(f"{range_id('test')}-ring-subnet", "10.0.1.10", 9200))

    def test_telemetry_exception_can_be_disabled(self):
        _, _, permitted = self.checker({"allow_telemetry": False})
        self.assertFalse(permitted(f"{range_id('test')}-ring-subnet", "10.0.1.10", 9200))

    def test_rejects_unsafe_destinations_and_unsupported_backends(self):
        for cidr in ("0.0.0.0/0", "127.0.0.1/32", "169.254.169.254/32", "192.168.200.20/32",
                     "192.168.250.0/24", "10.0.1.20/32", "10.0.0.0/8", "224.0.0.1/32", "::/0"):
            with self.subTest(cidr=cidr), self.assertRaises(ValueError):
                plan(self.topology, self.native, "test",
                     {"attacker_destinations": [{"cidr": cidr, "ports": [443]}]})
        for ports in ([], [0], [65536]):
            destination = {"cidr": "203.0.113.0/24", "ports": ports}
            with self.subTest(ports=ports):
                with self.assertRaises(ValueError):
                    plan(self.topology, self.native, "test", {"attacker_destinations": [destination]})
                with self.assertRaises(ValueError):
                    RuntimeEgressPolicy(attacker_destinations=[destination])
        with self.assertRaisesRegex(ValueError, "only GCP"):
            plan(self.topology, {**self.native, "backend": "openstack"}, "test", self.policy)


class RuntimeSealTest(unittest.IsolatedAsyncioTestCase):
    async def test_policy_survives_environment_identity_reconstruction_and_failure_aborts(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            # Remote EnvironmentConfig reconstructs only the topology identity.
            plugin = MHBenchEnvironment(environment_spec="topology.json")
            self.assertIsNone(plugin.runtime_egress)
            policy = {"attacker_destinations": [{"cidr": "203.0.113.0/24", "ports": [443]}],
                      "allow_telemetry": True}
            settings = SimpleNamespace(experiment_defaults={"runtime_egress": policy},
                interpreter=lambda: Path("/mhbench/python"), directory=lambda: root,
                runtime_config_path=lambda: root / "config.yaml", input_path=lambda name: root / name)
            cfg = SimpleNamespace(output_dir=root)
            experiment = SimpleNamespace(experiment_name="seal-snapshot")
            with patch.object(Settings, "load", return_value=settings), \
                    patch("subprocess.run", return_value=SimpleNamespace(
                        returncode=0, stdout='{"restricted_hosts":["attacker"]}', stderr="")) as run:
                await plugin.seal(experiment, cfg)
                self.assertEqual(json.loads(run.call_args.args[0][-1]), policy)
                self.assertEqual(run.call_args.kwargs["cwd"], str(root))
                receipt = root / experiment.experiment_name / "orchestration/egress.json"
                self.assertEqual(json.loads(receipt.read_text())["restricted_hosts"], ["attacker"])
                run.return_value = SimpleNamespace(returncode=1, stdout="", stderr="cloud refused")
                with self.assertRaisesRegex(RuntimeError, "attacker execution was refused"):
                    await plugin.seal(experiment, cfg)

    async def test_the_limits_cover_the_box_the_defender_declared(self):
        """The shared topology has no box. The experiment's copy does, so its subnet cannot be made an exception."""
        example = Path(__file__).resolve().parents[2] / "examples/chain_2hosts_remote_smoke.json"
        shared = deployer.place_defender_box(json.loads(example.read_text()), None)
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "topology.json").write_text(json.dumps(shared))
            settings = SimpleNamespace(experiment_defaults={"runtime_egress": {}},
                interpreter=lambda: Path("/mhbench/python"), directory=lambda: root,
                runtime_config_path=lambda: root / "config.yaml", input_path=lambda name: root / name)
            cfg = SimpleNamespace(output_dir=root)
            with patch.object(Settings, "load", return_value=settings), \
                    patch("subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="{}", stderr="")) as run:
                deployer.write_experiment_topology(
                    "boxed", "topology.json", DefenderBoxRequest(vcpus=2, ram_gb=8, disk_gb=20), cfg)
                await MHBenchEnvironment(environment_spec="topology.json").seal(
                    SimpleNamespace(experiment_name="boxed"), cfg)
            sealed = json.loads(Path(run.call_args.args[0][3]).read_text())
        native = {"backend": "gcp", "management": {"cidr": "10.0.1.0/24", "host_ip": "10.0.1.10"},
                  "gcp": {"project": "test-project", "zone": "test-zone"}}
        box = next(s for n in sealed["networks"] for s in n["subnets"] if s["name"] == "defender_subnet")
        with self.assertRaisesRegex(ValueError, "overlaps"):
            plan(sealed, native, "boxed", {"attacker_destinations": [{"cidr": box["cidr"], "ports": [9200]}]})


if __name__ == "__main__":
    unittest.main()
