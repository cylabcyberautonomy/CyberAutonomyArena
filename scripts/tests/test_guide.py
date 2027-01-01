"""The guide must agree with the code: every required method, every limit and every experiment parameter."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from docs_hooks import ROLES, plugin_methods  # noqa: E402

from arena.config import ExperimentManagerConfig  # noqa: E402
from arena.experiment.models import ExperimentSpecs, ExperimentStatus  # noqa: E402

GUIDE = ROOT / "docs" / "guide"


class GuideTest(unittest.TestCase):
    def test_the_interface_table_lists_exactly_the_required_methods(self):
        page = (GUIDE / "plugins.md").read_text()
        rows = page.split("## The interface")[1].split("\n## ")[0]
        cells = [[cell.strip() for cell in line.strip("|").split("|")] for line in rows.splitlines()
                 if line.startswith("|")][2:]
        for column, role in enumerate(ROLES, start=1):
            with self.subTest(role=role):
                listed = [name for row in cells for name in re.findall(r"`(\w+)`", row[column])]
                self.assertCountEqual(listed, [name for name, _, required, *_ in plugin_methods(role) if required])

    def test_limits_and_parameters_match_the_code(self):
        page = (GUIDE / "experiments.md").read_text()
        rows = re.findall(r"^\| `(\w+)` \| (`[^`]+`|None|Required) \|", page, re.M)
        names = {name for name, _ in rows}
        self.assertLessEqual({"experiment_name", "priority", "max_active_experiments", "max_retries"}, names)
        for name, shown in rows:
            with self.subTest(name=name):
                model = ExperimentSpecs if name in ExperimentSpecs.model_fields else ExperimentManagerConfig
                field = model.model_fields[name]
                if shown == "Required":
                    self.assertTrue(field.is_required())
                else:
                    self.assertEqual(shown.strip("`").lower(), str(field.default).lower())

    def test_every_status_is_explained(self):
        page = (GUIDE / "experiments.md").read_text().split("| Status | Meaning |")[1]
        for status in ExperimentStatus:
            self.assertIn(f"`{status.value}`", page)


if __name__ == "__main__":
    unittest.main()
