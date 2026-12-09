"""Tests for the Task 5 mitigation-plan foundation."""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from mitigate import MitigationError, apply_mitigations, budget_limits, check_budget  # noqa: E402


class MitigationPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((ROOT / "network.json").read_text(encoding="utf-8"))

    def test_assignment_budget_limits_are_derived_from_the_input_total(self):
        self.assertEqual(budget_limits(self.data), {30: 74010.0, 60: 148020.0})

    def test_patch_plan_removes_only_its_declared_cve_instance(self):
        model, plan = apply_mitigations(self.data, ["M07"])
        h13 = next(host for host in model["network"]["hosts"] if host["id"] == "H13")

        self.assertEqual(h13["vulnerabilities"], [])
        self.assertEqual(plan["effects"]["patched_cves"], [{"host": "H13", "cve": "CVE-2020-1472"}])
        original_h13 = next(host for host in self.data["network"]["hosts"] if host["id"] == "H13")
        self.assertEqual(len(original_h13["vulnerabilities"]), 1)

    def test_m12_uses_machine_readable_trust_targets(self):
        model, plan = apply_mitigations(self.data, ["M12"])
        remaining = {trust["id"] for trust in model["network"]["trust_relations"]}

        self.assertFalse({"T4", "T6", "T9"} & remaining)
        self.assertEqual(set(plan["effects"]["removed_trusts"]), {"T4", "T6", "T9"})

    def test_block_flow_is_an_explicit_overlay_not_a_destructive_wildcard_edit(self):
        model, plan = apply_mitigations(self.data, ["M10"])

        expected = {"mitigation": "M10", "source": "H01", "destination": "H20", "port": 3306}
        self.assertIn(expected, model["_mitigation_context"]["blocked_flows"])
        self.assertEqual(plan["effects"]["blocked_flows"], [expected])
        self.assertEqual(len(model["network"]["firewall_rules"]), len(self.data["network"]["firewall_rules"]))

    def test_budget_check_detects_a_plan_above_thirty_percent(self):
        _, plan = apply_mitigations(self.data, ["M05", "M11", "M14"])
        result = check_budget(plan, 30)

        self.assertEqual(plan["selected_cost"], 100000)
        self.assertFalse(result["within_budget"])
        self.assertEqual(result["limit"], 74010.0)

    def test_unknown_or_repeated_selection_is_rejected(self):
        with self.assertRaisesRegex(MitigationError, "unknown mitigation"):
            apply_mitigations(self.data, ["M99"])
        with self.assertRaisesRegex(MitigationError, "duplicate mitigation"):
            apply_mitigations(self.data, ["M07", "M07"])


if __name__ == "__main__":
    unittest.main()
