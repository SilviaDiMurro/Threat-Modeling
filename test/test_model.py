"""Sanity tests for the Task 1 system graph."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from loader import load_json, validate_document  # noqa: E402
from model import build_system_graph, graph_summary  # noqa: E402


class SystemGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = load_json(ROOT / "network.json")
        report, _ = validate_document(data)
        assert report.valid, report.errors
        cls.graph = build_system_graph(data)
        cls.summary = graph_summary(cls.graph)

    def test_expected_node_and_edge_counts(self):
        self.assertEqual(self.summary["nodes"], 107)
        self.assertEqual(self.summary["edges"], 116)
        self.assertEqual(
            self.summary["node_types"],
            {
                "zone": 7,
                "host": 27,
                "service": 37,
                "data_asset": 33,
                "external_entity": 3,
            },
        )
        self.assertEqual(
            self.summary["edge_relations"],
            {
                "contains": 27,
                "exposes": 37,
                "stores": 33,
                "data_flow": 10,
                "trust": 9,
            },
        )

    def test_customer_order_flow_ends_at_the_https_service(self):
        flow_edges = [
            (source, target, attributes)
            for source, target, _, attributes in self.graph.edges(keys=True, data=True)
            if attributes.get("source_id") == "F1"
        ]

        self.assertEqual(len(flow_edges), 1)
        source, target, attributes = flow_edges[0]
        self.assertEqual(source, "external:ext-customer")
        self.assertEqual(target, "service:H01:https")
        self.assertEqual(attributes["relation"], "data_flow")
        self.assertTrue(attributes["resolved_service"])
        self.assertTrue(attributes["crosses_trust_boundary"])

    def test_backup_ssh_flows_remain_visible_but_unresolved(self):
        self.assertEqual(self.summary["unresolved_data_flows"], ["F5", "F6", "F7"])
        flow_targets = {
            attributes["source_id"]: target
            for _, target, _, attributes in self.graph.edges(keys=True, data=True)
            if attributes.get("source_id") in {"F5", "F6", "F7"}
        }
        self.assertEqual(
            flow_targets,
            {"F5": "host:H20", "F6": "host:H21", "F7": "host:H22"},
        )

    def test_cached_domain_admin_trust_is_directed_and_preserved(self):
        trust_edges = [
            (source, target, attributes)
            for source, target, _, attributes in self.graph.edges(keys=True, data=True)
            if attributes.get("source_id") == "T6"
        ]

        self.assertEqual(len(trust_edges), 1)
        source, target, attributes = trust_edges[0]
        self.assertEqual(source, "host:H11")
        self.assertEqual(target, "host:H13")
        self.assertEqual(attributes["relation"], "trust")
        self.assertEqual(attributes["grants"], "root")
        self.assertEqual(attributes["requires"], "root on source")


if __name__ == "__main__":
    unittest.main()
