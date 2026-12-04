"""Sanity tests for Task 2 STRIDE threat elicitation."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from loader import load_json, validate_document  
from stride import STRIDE_PROPERTIES, build_stride_analysis  


class StrideTests(unittest.TestCase):
    # Load and validate network.json once, then run STRIDE analysis for all test
    @classmethod
    def setUpClass(cls):
        data = load_json(ROOT / "network.json")
        report, _ = validate_document(data)
        assert report.valid, report.errors
        cls.result = build_stride_analysis(data)
        cls.threats = cls.result["threats"]

    # Check that every threat has all 6 required fields and the right STRIDE-to-property mapping
    def test_required_columns_and_property_mapping(self):
        required = {
            "id",
            "element",
            "stride_category",
            "violated_property",
            "description",
            "trust_boundary_crossed",
        }
        for threat in self.threats:
            for field in required:
                self.assertTrue(threat[field], "missing {} in {}".format(field, threat))
            self.assertEqual(
                threat["violated_property"],
                STRIDE_PROPERTIES[threat["stride_category"]],
            )

    # Check: all six STRIDE categories appear in the output
    def test_all_six_stride_categories_are_represented(self):
        # Check: at least one threat of each STRIDE type
        categories = {threat["stride_category"] for threat in self.threats}
        self.assertEqual(categories, set(STRIDE_PROPERTIES))

    # Check: non feasible / impossible threats must be filtered out
    def test_impossible_threats_are_excluded(self):
        # H09 has 0 network reachers and is not an entry host.
        self.assertFalse(any(t["element_id"] == "host:H09" for t in self.threats))

        # H22 (fully patched distractor) must have no Spoofing, EoP, or CVE threats.
        h22_threats = [t for t in self.threats if t["element_id"] == "host:H22"]
        self.assertTrue(h22_threats)
        self.assertFalse(any(t["stride_category"] in {"Spoofing", "Elevation of Privilege"} for t in h22_threats))
        self.assertFalse(any("CVE-" in t["evidence"] for t in h22_threats))

        # H02 and H06 have 0 CVEs: only DoS is feasible.
        for host_id in ("host:H02", "host:H06"):
            categories = {t["stride_category"] for t in self.threats if t["element_id"] == host_id}
            self.assertEqual(categories, {"Denial of Service"})

        # F5, F6, F7 (unresolved SSH flows) must not emit active data-flow threats.
        for flow_id in ("flow:F5", "flow:F6", "flow:F7"):
            self.assertFalse(any(t["element_id"] == flow_id for t in self.threats))

        # Encrypted HTTPS flows F1 and F9 must not emit passive wire sniffing/tampering.
        for flow_id in ("flow:F1", "flow:F9"):
            categories = {t["stride_category"] for t in self.threats if t["element_id"] == flow_id}
            self.assertEqual(categories, {"Denial of Service"})

    # Check: key real CVEs and misconfigurations (MC1, MC2) are not accidentally filtered out
    def test_critical_real_vectors_and_misconfigs_are_present(self):
        evidences = " ".join(t["evidence"] for t in self.threats)
        for token in (
            "CVE-2020-1472",
            "CVE-2012-2122",
            "CVE-2016-5195",
            "CVE-2021-41773",
            "CVE-2019-11510",
            "CVE-2021-3156",
            "CVE-2021-44228",
            "MC1",
            "MC2",
        ):
            self.assertIn(token, evidences)


if __name__ == "__main__":
    unittest.main()