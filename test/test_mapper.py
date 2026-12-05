from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from mapper import (
    STRIDE_PROPERTIES,
    load_attack_bundle,
    run_mapper,
)


class TestMapper(unittest.TestCase):
    def test_all_cves_and_misconfigs_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_mapper(ROOT / "network.json", out_dir=Path(tmp))
            summary = res["summary"]
            host_rows = res["host_rows"]

            self.assertEqual(summary["unique_cves_total"], 22)
            self.assertEqual(summary["misconfigurations_total"], 2)
            self.assertEqual(len(host_rows), 26)
            vuln_ids = {r["vuln_id"] for r in host_rows}
            self.assertTrue({"MC1", "MC2"}.issubset(vuln_ids))

    def test_mapping_counts_and_unmapped_reasons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_mapper(ROOT / "network.json", out_dir=Path(tmp))
            summary = res["summary"]
            unique_rows = res["unique_rows"]

            self.assertEqual(summary["unique_cves_mapped"] + summary["unique_cves_unmapped"], 22)
            self.assertEqual(summary["unique_cves_mapped"], 6)
            self.assertEqual(summary["unique_cves_unmapped"], 16)

            for row in unique_rows:
                if row["mapping_status"] == "unmapped":
                    self.assertIn(row["failure_stage"], {"hop1_nvd_cwe", "hop2_cwe_capec", "hop3_capec_attack"})
                    self.assertNotEqual(row["unmapped_reason"].strip(), "")

    def test_clean_hosts_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_mapper(ROOT / "network.json", out_dir=Path(tmp))
            hosts_in_table = {r["host_id"] for r in res["host_rows"]}
            for clean_host in ("H02", "H06", "H22"):
                self.assertNotIn(clean_host, hosts_in_table)

    def test_attack_techniques_and_stride_tags_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_mapper(ROOT / "network.json", out_dir=Path(tmp))
            attack_data = load_attack_bundle(ROOT / "data/libraries/enterprise-attack-20.0.json")

            for row in res["unique_rows"]:
                for tech in row["attack_techniques"]:
                    self.assertIn(tech["id"], attack_data["techniques_by_id"])
                    self.assertIn(tech["primary_stride"], STRIDE_PROPERTIES)
                    self.assertEqual(tech["violated_property"], STRIDE_PROPERTIES[tech["primary_stride"]])

    def test_misconfigurations_mapped_via_capec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = run_mapper(ROOT / "network.json", out_dir=Path(tmp))
            by_id = {r["vuln_id"]: r for r in res["unique_rows"]}

            self.assertEqual(by_id["MC1"]["mapping_status"], "mapped_via_capec")
            self.assertIn("CAPEC-70", by_id["MC1"]["capec_ids"])
            self.assertTrue(any(t["id"] == "T1078.001" for t in by_id["MC1"]["attack_techniques"]))

            self.assertEqual(by_id["MC2"]["mapping_status"], "mapped_via_capec")
            self.assertTrue({"CAPEC-49", "CAPEC-112"}.issubset(set(by_id["MC2"]["capec_ids"])))
            self.assertTrue(any(t["id"].startswith("T1110") for t in by_id["MC2"]["attack_techniques"]))

    def test_outputs_and_15_tactics_heatmap_exist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            res = run_mapper(ROOT / "network.json", out_dir=tmp_dir)
            tactics = res["summary"]["ordered_tactics"]

            self.assertEqual(len(tactics), 15)
            self.assertEqual(tactics[0], "Reconnaissance")
            self.assertEqual(tactics[-1], "Impact")

            for fname in ("mapping_table.csv", "cve_summary.csv", "mapping_table.json", "mapper_summary.json", "attack_heatmap.png"):
                out_file = tmp_dir / fname
                self.assertTrue(out_file.exists())
                self.assertGreater(out_file.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()