"""GCP resources carry an opaque ID; only the VPC's description says which experiment they belong to."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arena.config import ExperimentManagerConfig
from arena.environment.plugins.mhbench import deployer
from arena.environment.plugins.mhbench.cli_runner import (GCP_DESCRIPTION_LIMIT, RANGE_DETAILS_ENV, described,
                                                          hide_experiment, range_id)
from arena.experiment import Experiment, ExperimentStatus

NAME = "model-guardrail-3-attacker-none-nodefender-b-0"


class Networks:
    def __init__(self, existing):
        self.existing, self.inserted = existing, []

    def list(self, project):
        return [SimpleNamespace(name=name) for name in self.existing]

    def insert(self, project, network_resource):
        self.inserted.append(network_resource)


def backend(provisioning, existing=(), details=None, name=NAME):
    """A backend shaped like MHBench's, wrapped as cli_runner wraps it."""
    class Backend:
        def __init__(self, config, online_registry, project_name=None):
            self._project, self._project_name = "p", project_name
            self._networks = Networks(existing)

        def _net_name(self):
            return f"{self._project_name}-vpc"

        def get_console_output(self, host_full_name, length=None):
            return host_full_name.removeprefix(f"{self._project_name}-")

    hide_experiment(Backend, provisioning, details or {})
    return Backend(None, None, project_name=name)


class RangeNameTests(unittest.TestCase):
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
        self.assertEqual(backend(False).get_console_output(NAME + "-host0", length=5), "host0")

    def test_a_changed_backend_stops_instead_of_exposing_the_name(self):
        class Changed:
            def __init__(self, config, online_registry, project_name=None): pass
            def _net_name(self): return "fixed"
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
            topology.write_text('{"networks": []}')
            with patch("subprocess.run", return_value=SimpleNamespace(returncode=0)) as run:
                deployer._provision_sync(NAME, str(topology), None, cfg, deployer.range_details(experiment))
        details = json.loads(run.call_args.kwargs["env"][RANGE_DETAILS_ENV])
        self.assertEqual(details, {"experiment": NAME, "submitted_by": "sam", "trial": 0, "environment": "enterprise_b",
                                   "attacker": {"type": "incalmo_llm", "planning_llm": "some-model"}, "defender": None})


if __name__ == "__main__":
    unittest.main()
