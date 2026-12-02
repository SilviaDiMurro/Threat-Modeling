"""Sanity tests for the automated Level-1 DFD projection."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from generate_dfd import build_dfd_view  # noqa: E402
from loader import load_json, validate_document  # noqa: E402
from model import build_system_graph  # noqa: E402


class LevelOneDfdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = load_json(ROOT / "network.json")
        report, _ = validate_document(data)
        assert report.valid, report.errors
        cls.view = build_dfd_view(build_system_graph(data))

    def test_dfd_has_typed_elements_for_hosts_and_external_entities(self):
        elements = self.view["elements"].values()
        self.assertEqual(len(self.view["elements"]), 30)
        self.assertEqual(sum(item["type"] == "process" for item in elements), 24)
        self.assertEqual(sum(item["type"] == "data_store" for item in elements), 3)
        self.assertEqual(sum(item["type"] == "external_entity" for item in elements), 3)
        self.assertEqual(
            {item["source_id"] for item in self.view["elements"].values() if item["type"] == "data_store"},
            {"H20", "H21", "H22"},
        )

    def test_all_declared_business_flows_are_retained_at_host_level(self):
        flows = {flow["id"]: flow for flow in self.view["data_flows"]}
        self.assertEqual(set(flows), {"F{}".format(number) for number in range(1, 11)})
        self.assertEqual(flows["F1"]["source"], "external:ext-customer")
        self.assertEqual(flows["F1"]["target"], "host:H01")
        self.assertEqual(flows["F3"]["target"], "host:H20")
        self.assertFalse(flows["F5"]["resolved_service"])

    def test_directed_trust_relations_are_distinguished_from_data_flows(self):
        trusts = {trust["id"]: trust for trust in self.view["trust_relations"]}
        self.assertEqual(len(trusts), 9)
        self.assertEqual(trusts["T6"]["source"], "host:H11")
        self.assertEqual(trusts["T6"]["target"], "host:H13")
        self.assertEqual(trusts["T6"]["grants"], "root")


if __name__ == "__main__":
    unittest.main()
