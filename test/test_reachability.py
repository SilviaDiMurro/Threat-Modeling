"""Sanity tests for Task 1 ACL and service-aware reachability."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from loader import load_json, validate_document  # noqa: E402
from reachability import build_reachability  # noqa: E402


class ReachabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = load_json(ROOT / "network.json")
        report, _ = validate_document(data)
        assert report.valid, report.errors
        cls.result = build_reachability(data)
        cls.matrix = cls.result["matrix"]

    def test_internet_can_reach_only_declared_public_web_services_on_h01(self):
        cell = self.matrix["internet"]["H01"]

        self.assertEqual(cell["acl_ports"], [80, 443])
        self.assertEqual(
            {(service["name"], service["port"]) for service in cell["services"]},
            {("http", 80), ("https", 443)},
        )
        self.assertEqual(cell["basis"], "firewall_rule")

    def test_inter_zone_rules_are_directional(self):
        self.assertEqual(self.matrix["H01"]["H17"]["acl_ports"], [8080])
        self.assertEqual(self.matrix["H17"]["H01"]["acl_ports"], [])
        self.assertEqual(self.matrix["H17"]["H01"]["basis"], "default_deny")

    def test_intra_zone_assumption_reaches_declared_services_only(self):
        cell = self.matrix["H13"]["H17"]

        self.assertEqual(cell["basis"], "intra_zone_assumption")
        self.assertEqual(cell["acl_ports"], [8080])
        self.assertEqual([(service["name"], service["port"]) for service in cell["services"]], [("http", 8080)])

    def test_backup_ssh_is_acl_allowed_but_not_service_reachable(self):
        cell = self.matrix["H18"]["H20"]

        self.assertEqual(cell["acl_ports"], [22])
        self.assertEqual(cell["matching_allow_rules"], [18])
        self.assertEqual(cell["services"], [])

    def test_declared_flow_results_preserve_the_three_inventory_gaps(self):
        checks = {check["id"]: check for check in self.result["declared_data_flow_checks"]}

        self.assertEqual(self.result["summary"]["declared_data_flows_service_reachable"], 7)
        self.assertEqual(self.result["summary"]["declared_data_flows_acl_only"], 3)
        self.assertTrue(checks["F3"]["service_reachable"])
        self.assertTrue(checks["F5"]["acl_reachable"])
        self.assertFalse(checks["F5"]["service_reachable"])


if __name__ == "__main__":
    unittest.main()
