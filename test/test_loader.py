"""Sanity tests for script/loader.py."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))

from loader import load_json, validate_document  # noqa: E402


class LoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.network_path = ROOT / "network.json"
        cls.valid_network = load_json(cls.network_path)

    def test_real_network_is_valid(self):
        report, summary = validate_document(self.valid_network)

        self.assertTrue(report.valid, report.errors)
        self.assertEqual(summary["hosts"], 27)
        self.assertEqual(summary["zones"], 7)
        self.assertEqual(summary["unique_cves"], 22)
        self.assertEqual(summary["cve_instances"], 24)
        self.assertEqual(summary["mitigations"], 18)

    def test_backup_ssh_discrepancies_are_warnings(self):
        report, _ = validate_document(self.valid_network)

        self.assertEqual(len(report.errors), 0)
        self.assertEqual(len(report.warnings), 3)
        self.assertTrue(all("no declared matching service" in warning for warning in report.warnings))

    def test_invalid_json_is_rejected_with_a_readable_error(self):
        with tempfile.TemporaryDirectory() as directory:
            invalid_file = Path(directory) / "invalid.json"
            invalid_file.write_text('{"metadata": ', encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "invalid JSON at line"):
                load_json(invalid_file)

    def test_unknown_host_zone_is_an_error(self):
        invalid_network = copy.deepcopy(self.valid_network)
        invalid_network["network"]["hosts"][0]["zone"] = "unknown-zone"

        report, _ = validate_document(invalid_network)

        self.assertFalse(report.valid)
        self.assertTrue(
            any("host 'H01' references unknown zone 'unknown-zone'" in error for error in report.errors)
        )

    def test_patch_target_must_be_a_cve_on_its_host(self):
        invalid_network = copy.deepcopy(self.valid_network)
        invalid_network["mitigations"][0]["targets"] = [["H01", "CVE-9999-9999"]]

        report, _ = validate_document(invalid_network)

        self.assertFalse(report.valid)
        self.assertTrue(
            any("targets missing CVE 'CVE-9999-9999' on host 'H01'" in error for error in report.errors)
        )


if __name__ == "__main__":
    unittest.main()
