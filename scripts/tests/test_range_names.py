"""GCP resources carry an opaque ID; only the VPC's description says which experiment they belong to."""
import json
import re
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.config import ExperimentManagerConfig
from arena.environment.plugins.mhbench import deployer, leftovers
from arena.environment.plugins.mhbench.cli_runner import (GCP_DESCRIPTION_LIMIT, RANGE_DETAILS_ENV, described,
                                                          hide_experiment, range_id)
from arena.environment.plugins.mhbench import egress
from arena.experiment import Experiment, ExperimentStatus

# An MHBench checkout reduced to what leftovers.py imports. Its cloud holds the networks listed in config.json.
CHECKOUT = {
    "config/config.py": """
import json
class Config:
    load = staticmethod(lambda path: json.loads(path.read_text()))
""",
    "src/deployment/online_registry_service.py": "OnlineRegistryService = lambda config: None",
    "src/deployment/spec_parsers.py": "class JsonSpecParser:\n    parse = lambda self, path: None",
    "src/deployment/backends/__init__.py": """
def build_backend(config, registry, project_name):
    from .gcp_backend import GCPBackend
    return GCPBackend(config, registry, project_name=project_name)
""",
    "src/deployment/backends/gcp_backend.py": """
from types import SimpleNamespace as Item
class Cloud:
    def __init__(self, items): self.items = items
    def list(self, **_): return self.items
    def delete(self, **_): pass
class GCPBackend:
    name = "gcp"
    def __init__(self, config, online_registry, project_name=None):
        self._project, self._zone, self._project_name = "p", "z", project_name
        self._networks = Cloud([Item(name=name) for name in config["networks"]])
        self._instances = Cloud([Item(name="vm-" + name, network_interfaces=[Item(network="p/global/networks/" + name)])
                                 for name in config["networks"]])
        self._firewalls = Cloud([])
    def _net_name(self): return self._project_name + "-vpc"
    def _inst(self, name): return name
    def get_console_output(self, host_full_name): return host_full_name
""",
}

NAME = "model-guardrail-3-attacker-none-nodefender-b-0"


class Networks:
    def __init__(self, existing):
        self.existing, self.inserted = existing, []

    def list(self, project):
        return [SimpleNamespace(name=name) for name in self.existing]

    def insert(self, project, network_resource):
        self.inserted.append(network_resource)


class Instances:
    """The VMs of one zone, by name, each with the network it is in."""
    def __init__(self, networks):
        self.networks = dict(networks)

    def get(self, project, zone, instance):
        return SimpleNamespace(network_interfaces=[SimpleNamespace(
            network=f"https://www.googleapis.com/compute/v1/projects/p/global/networks/{self.networks[instance]}")])

    def delete(self, project, zone, instance):
        del self.networks[instance]


def backend(provisioning, existing=(), details=None, name=NAME, vms=()):
    """A backend shaped like MHBench's, wrapped as cli_runner wraps it."""
    class Backend:
        def __init__(self, config, online_registry, project_name=None):
            self._project, self._project_name = "p", project_name
            self._networks, self._instances, self._zone = Networks(existing), Instances(vms), "z"

        def _net_name(self):
            return f"{self._project_name}-vpc"

        def _inst(self, name):
            return re.sub("[^a-z0-9-]", "-", name.lower())[:63]

        def get_console_output(self, host_full_name, length=None):
            return host_full_name.removeprefix(f"{self._project_name}-")

    hide_experiment(Backend, provisioning, details or {})
    return Backend(None, None, project_name=name)


class RangeNameTests(unittest.TestCase):
    def test_egress_limits_find_the_range_under_the_names_it_was_built_with(self):
        range_backend, long_host = backend(True), "h" * 70
        topology = {"networks": [{"subnets": [
            {"name": "attacker_subnet", "cidr": "192.168.1.0/24", "hosts": [{"name": "attacker"}]},
            {"name": "web_subnet", "cidr": "192.168.2.0/24", "hosts": [{"name": "Web_0"}, {"name": long_host}]}]}]}
        native = {"backend": "gcp", "management": {"cidr": "10.0.1.0/24", "host_ip": "10.0.1.10"}, "gcp": {"project": "p"}}
        rules, hosts = egress.plan(topology, native, NAME, {})
        self.assertEqual({rule["network"] for rule in rules}, {f"projects/p/global/networks/{range_backend._net_name()}"})
        self.assertEqual([name for name, _ in hosts], [range_backend._inst(name) for name in ("attacker", "Web_0", long_host)])
        self.assertEqual({tag for _, tag in hosts}, {f"{range_id(NAME)}-attacker-subnet", f"{range_id(NAME)}-web-subnet"})

    def test_egress_limits_run_as_a_script(self):
        """MHBench's interpreter runs the file directly, where a relative import does not work."""
        result = subprocess.run([sys.executable, "-c", f"import runpy; runpy.run_path({egress.__file__!r})"],
                                cwd=Path(egress.__file__).parent, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)

    def leftovers(self, networks):
        """What the real leftovers.py reports for NAME when the cloud holds these networks."""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name, code in CHECKOUT.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(code)
            (root / "config.json").write_text(json.dumps({"networks": networks}))
            result = subprocess.run([sys.executable, leftovers.__file__, directory, str(root / "config.json"), "topology",
                                     NAME, str(root / "out.json")], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads((root / "out.json").read_text())

    def test_a_range_that_outlives_its_teardown_is_reported(self):
        """Looking for it under the experiment's name would find nothing and pass a failed teardown."""
        other = range_id(NAME + "1") + "-vpc"
        for own in (range_id(NAME) + "-vpc", NAME + "-vpc"):   # and one deployed before ranges had IDs
            with self.subTest(own=own):
                self.assertEqual(self.leftovers([own, other]), [f"network {own}", f"machine vm-{own}"])
        self.assertEqual(self.leftovers([other]), [])

    def test_id_says_nothing_and_leaves_room_for_every_suffix(self):
        self.assertRegex(range_id(NAME), r"^r[0-9a-f]{12}$")
        self.assertNotEqual(range_id(NAME), range_id(NAME + "1"))
        self.assertLessEqual(len(range_id("x" * 200) + "-employee-one-subnet-egress-internal"), 63)

    def test_provisioning_describes_the_vpc_and_keeps_other_stamps(self):
        made = backend(True, details={"trial": 2})
        vpc = SimpleNamespace(name=made._net_name(), description='{"mhbench": {"owner": "x"}}')
        made._networks.insert(project="p", network_resource=vpc)
        self.assertEqual(vpc.name, range_id(NAME) + "-vpc")
        self.assertEqual(json.loads(made._networks.inserted[0].description),
                         {"mhbench": {"owner": "x"}, "arena": {"experiment": NAME, "trial": 2}})

    def test_teardown_finds_ranges_from_before_ids(self):
        old, new = NAME + "-vpc", range_id(NAME) + "-vpc"
        for existing, expected in [((old,), old), ((new,), new), ((old, new), new), ((), new)]:
            with self.subTest(existing=existing):
                self.assertEqual(backend(False, existing)._net_name(), expected)

    def test_console_is_found_by_the_experiment_name(self):
        self.assertEqual(backend(False).get_console_output(NAME + "-host0", length=5), f"host0-{range_id(NAME)}")

    def test_ranges_sharing_a_zone_have_different_vm_names(self):
        one, two = backend(True)._inst, backend(True, name=NAME + "1")._inst
        for host in ("management-host", "external_attacker", "h" * 80):
            with self.subTest(host=host):
                self.assertNotEqual(one(host), two(host))
                self.assertTrue(one(host).endswith("-" + range_id(NAME)))
                self.assertLessEqual(len(one(host)), 63)

    def test_only_the_ranges_own_vms_are_deleted(self):
        own, other = range_id(NAME) + "-vpc", range_id(NAME + "1") + "-vpc"
        made = backend(False, vms={"management-host": other, "decoy": own, f"host0-{range_id(NAME)}": own})
        with self.assertRaisesRegex(RuntimeError, "Kept VM management-host"):
            made._instances.delete(project="p", zone="z", instance="management-host")
        for name in ("decoy", f"host0-{range_id(NAME)}"):
            made._instances.delete(project="p", zone="z", instance=name)
        self.assertEqual(made._instances.networks, {"management-host": other})

    def test_a_changed_backend_stops_instead_of_exposing_the_name(self):
        class Changed:
            def __init__(self, config, online_registry, project_name=None): pass
            def _net_name(self): return "fixed"
            def _inst(self, name): return name
            def get_console_output(self, name): pass
        hide_experiment(Changed, True, {})
        with self.assertRaisesRegex(RuntimeError, "update the Arena adapter"):
            Changed(None, None, project_name=NAME)
        with self.assertRaisesRegex(RuntimeError, "interface changed"):
            hide_experiment(object, True, {})

    def test_description_limit_is_explained(self):
        self.assertEqual(json.loads(described("by hand", {}))["note"], "by hand")
        with self.assertRaisesRegex(ValueError, "Shorten the experiment name"):
            described("", {"experiment": "x" * GCP_DESCRIPTION_LIMIT})

    def test_provisioning_passes_only_listed_plugin_fields(self):
        experiment = Experiment(NAME, ExperimentStatus.QUEUED,
                                {"environment_plugin": "mhbench", "environment_spec": "environments/enterprise_b.json"},
                                attacker=SimpleNamespace(type="incalmo_llm", planning_llm="some-model", api_key="SECRET"))
        experiment.submitted_by = "sam"
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "input.env").write_text("")
            values = {"checkout": str(root), "env_file": str(root / "input.env"), "backend": {"cloud_backend": "gcp"},
                      "repository_files": {"config/config.yaml": "backend: gcp\n"}}
            cfg = ExperimentManagerConfig(arena_host_ip="localhost", output_dir=root / "output", plugins={"mhbench": values})
            topology = root / "enterprise_b.json"
            topology.write_text(json.dumps({"networks": [{"subnets": [{"hosts": [
                {"name": "attacker", "vm_type": "kali_running", "ip_address": "10.0.0.2"}]}]}]}))
            deployed = root / "output" / NAME / "experiment" / "provision_result.json"
            deployed.parent.mkdir(parents=True)
            deployed.write_text('{"mgmt_ip": "192.0.2.1"}')
            with patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as run:
                deployer._provision_sync(NAME, str(topology), None, cfg, deployer.range_details(experiment))
        details = json.loads(run.call_args.kwargs["env"][RANGE_DETAILS_ENV])
        self.assertEqual(details, {"experiment": NAME, "submitted_by": "sam", "trial": 0, "environment": "enterprise_b",
                                   "attacker": {"type": "incalmo_llm", "planning_llm": "some-model"}, "defender": None})


if __name__ == "__main__":
    unittest.main()
