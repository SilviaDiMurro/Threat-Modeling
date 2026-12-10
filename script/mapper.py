#!/usr/bin/env python3
"""Map CVEs and misconfigurations to CWE, CAPEC, ATT&CK, and STRIDE (Task 3).

Usage:
    python script/mapper.py network.json

Outputs (by default) are written to ``output/mapper/``:
* ``mapping_table.csv``
* ``cve_summary.csv``
* ``mapping_table.json``
* ``mapper_summary.json``
* ``attack_heatmap.png``
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from loader import load_json, validate_document

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
DEFAULT_NVD_CACHE = Path("data/libraries/nvd_cache.json")
DEFAULT_CAPEC_XML = Path("data/libraries/capec_latest.xml")
DEFAULT_ATTACK_JSON = Path("data/libraries/enterprise-attack-20.0.json")
DEFAULT_OUT_DIR = Path("output/mapper")

CAPEC_NS = {"capec": "http://capec.mitre.org/capec-3"}

STRIDE_PROPERTIES = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-Repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}

TACTIC_TO_STRIDE = {
    "Reconnaissance": "Information Disclosure",
    "Resource Development": "Tampering",
    "Initial Access": "Elevation of Privilege",
    "Execution": "Elevation of Privilege",
    "Persistence": "Tampering",
    "Privilege Escalation": "Elevation of Privilege",
    "Stealth": "Repudiation",
    "Defense Impairment": "Tampering",
    "Credential Access": "Information Disclosure",
    "Discovery": "Information Disclosure",
    "Lateral Movement": "Elevation of Privilege",
    "Collection": "Information Disclosure",
    "Command and Control": "Elevation of Privilege",
    "Exfiltration": "Information Disclosure",
    "Impact": "Denial of Service",
}

TECHNIQUE_STRIDE_OVERRIDES = {
    "T1078": "Spoofing",       # Valid Accounts
    "T1078.001": "Spoofing",   # Valid Accounts: Default Accounts
    "T1110": "Spoofing",       # Brute Force
    "T1110.001": "Spoofing",   # Brute Force: Password Guessing
    "T1036": "Spoofing",       # Masquerading
    "T1556": "Spoofing",       # Modify Authentication Process
    "T1070": "Repudiation",    # Indicator Removal
    "T1485": "Tampering",      # Data Destruction
    "T1565": "Tampering",      # Data Manipulation
}

MISCONFIG_CAPECS = {
    "MC1": ["CAPEC-70"],               # Default administrator credentials on web UI
    "MC2": ["CAPEC-49", "CAPEC-112"],  # SSH password authentication enabled, no lockout
}

ZONE_ORDER = ["dmz", "corp-lan", "server-lan", "db-zone", "dev-lan", "mgmt"]


def collect_unique_cves(doc: Dict[str, Any]) -> List[str]:
    cves = set()
    for host in doc["network"]["hosts"]:
        for vuln in host.get("vulnerabilities", []):
            cves.add(vuln["cve"])
    return sorted(cves)


def extract_cwes(cve_obj: Dict[str, Any]) -> List[str]:
    cwes: List[str] = []
    for w in cve_obj.get("weaknesses", []):
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val and val not in cwes:
                cwes.append(val)
    return cwes


def extract_cvss(cve_obj: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve_obj.get("metrics", {})
    for key, ver in [("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")]:
        items = metrics.get(key, [])
        if items:
            m = next((x for x in items if x.get("source") == "nvd@nist.gov"), items[0])
            data = m.get("cvssData", {})
            return {
                "cvss_version": ver,
                "cvss_score": data.get("baseScore"),
                "cvss_severity": m.get("baseSeverity") or data.get("baseSeverity", ""),
                "cvss_vector": data.get("vectorString", ""),
                "in_cisa_kev": bool(cve_obj.get("cisaExploitAdd")),
            }
    return {
        "cvss_version": "",
        "cvss_score": None,
        "cvss_severity": "",
        "cvss_vector": "",
        "in_cisa_kev": bool(cve_obj.get("cisaExploitAdd")),
    }


def fetch_cve_from_nvd(cve_id: str, max_retries: int = 3) -> Dict[str, Any]:
    url = NVD_API_URL.format(cve_id=cve_id)
    req = urllib.request.Request(url, headers={"User-Agent": "ACME-ThreatModeling-HW3/1.0"})
    for attempt in range(1, max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                vulns = payload.get("vulnerabilities", [])
                return vulns[0]["cve"] if vulns else {"id": cve_id, "error": "Not found"}
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
            if attempt == max_retries:
                raise RuntimeError(f"Errore NVD per {cve_id}: {exc}") from exc
            time.sleep(15 * attempt)
    return {}


def load_or_fetch_nvd_cache(cves: List[str], cache_path: Path) -> Dict[str, Any]:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache: Dict[str, Any] = {}
    if cache_path.exists():
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
    missing = [c for c in cves if c not in cache]
    if missing:
        for idx, cve_id in enumerate(missing, start=1):
            cache[cve_id] = fetch_cve_from_nvd(cve_id)
            cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
            if idx < len(missing):
                time.sleep(6.5)
    return cache


def load_capec_catalog(capec_xml: Path) -> Dict[str, Any]:
    tree = ET.parse(capec_xml)
    root = tree.getroot()
    version = root.attrib.get("Version", "unknown")
    date = root.attrib.get("Date", "unknown")

    cwe_to_capecs: Dict[str, List[str]] = defaultdict(list)
    capec_info: Dict[str, Dict[str, Any]] = {}

    for ap in root.findall(".//capec:Attack_Patterns/capec:Attack_Pattern", CAPEC_NS):
        status = ap.attrib.get("Status", "")
        if status in {"Deprecated", "Obsolete"}:
            continue

        capec_id = f"CAPEC-{ap.attrib['ID']}"
        name = ap.attrib.get("Name", "")

        attack_ids: List[str] = []
        for tm in ap.findall("./capec:Taxonomy_Mappings/capec:Taxonomy_Mapping", CAPEC_NS):
            if tm.attrib.get("Taxonomy_Name") == "ATTACK":
                entry_id_el = tm.find("capec:Entry_ID", CAPEC_NS)
                if entry_id_el is not None and entry_id_el.text:
                    tid = entry_id_el.text.strip()
                    if not tid.startswith("T"):
                        tid = f"T{tid}"
                    if tid not in attack_ids:
                        attack_ids.append(tid)

        capec_info[capec_id] = {
            "id": capec_id,
            "name": name,
            "status": status,
            "attack_ids": attack_ids,
        }

        for rw in ap.findall("./capec:Related_Weaknesses/capec:Related_Weakness", CAPEC_NS):
            cwe_num = rw.attrib.get("CWE_ID", "").strip()
            if cwe_num:
                cwe_id = f"CWE-{cwe_num}"
                if capec_id not in cwe_to_capecs[cwe_id]:
                    cwe_to_capecs[cwe_id].append(capec_id)

    return {
        "version": version,
        "date": date,
        "cwe_to_capecs": dict(cwe_to_capecs),
        "capec_info": capec_info,
    }


def load_attack_bundle(attack_json: Path) -> Dict[str, Any]:
    bundle = json.loads(attack_json.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    tactics_by_shortname: Dict[str, Dict[str, str]] = {}
    tactic_order_ids: List[str] = []
    tactics_by_stix_id: Dict[str, Dict[str, str]] = {}
    techniques_by_id: Dict[str, Dict[str, Any]] = {}
    techniques_by_stix: Dict[str, Dict[str, Any]] = {}
    revoked_by: Dict[str, str] = {}
    attack_spec_version = "unknown"

    for obj in objects:
        if obj.get("type") == "x-mitre-collection":
            attack_spec_version = obj.get("x_mitre_version", "unknown")
        elif obj.get("type") == "x-mitre-tactic":
            ext_id = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id", "")
            t_info = {
                "id": ext_id,
                "name": obj.get("name", ""),
                "shortname": obj.get("x_mitre_shortname", ""),
            }
            tactics_by_shortname[t_info["shortname"]] = t_info
            tactics_by_stix_id[obj["id"]] = t_info
        elif obj.get("type") == "x-mitre-matrix":
            tactic_order_ids = obj.get("tactic_refs", [])
        elif obj.get("type") == "relationship" and obj.get("relationship_type") == "revoked-by":
            revoked_by[obj["source_ref"]] = obj["target_ref"]

    ordered_tactics = [
        tactics_by_stix_id[sid]["name"]
        for sid in tactic_order_ids
        if sid in tactics_by_stix_id
    ]
    tactic_rank = {name: idx for idx, name in enumerate(ordered_tactics)}

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        ext_id = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                ext_id = ref.get("external_id", "")
                break
        if not ext_id:
            continue

        tactics: List[str] = []
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                sn = phase.get("phase_name", "")
                t_name = tactics_by_shortname.get(sn, {}).get("name", sn)
                if t_name not in tactics:
                    tactics.append(t_name)

        # Ordina le tattiche secondo la matrice ATT&CK v20
        tactics.sort(key=lambda t: tactic_rank.get(t, 999))

        tech = {
            "id": ext_id,
            "stix_id": obj["id"],
            "name": obj.get("name", ""),
            "tactics": tactics,
            "revoked": bool(obj.get("revoked", False)),
            "deprecated": bool(obj.get("x_mitre_deprecated", False)),
        }
        techniques_by_id[ext_id] = tech
        techniques_by_stix[obj["id"]] = tech

    return {
        "version": attack_spec_version,
        "ordered_tactics": ordered_tactics,
        "techniques_by_id": techniques_by_id,
        "techniques_by_stix": techniques_by_stix,
        "revoked_by": revoked_by,
    }


def resolve_attack_technique(tid: str, attack_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    tech = attack_data["techniques_by_id"].get(tid)
    if not tech:
        return None
    if tech["revoked"] and tech["stix_id"] in attack_data["revoked_by"]:
        target_stix = attack_data["revoked_by"][tech["stix_id"]]
        replacement = attack_data["techniques_by_stix"].get(target_stix)
        if replacement:
            return replacement
    return tech


def map_technique_to_stride(tech: Dict[str, Any]) -> Tuple[str, List[str]]:
    tid = tech["id"]
    base_tid = tid.split(".")[0]
    all_tags: List[str] = []
    if tid in TECHNIQUE_STRIDE_OVERRIDES:
        all_tags.append(TECHNIQUE_STRIDE_OVERRIDES[tid])
    elif base_tid in TECHNIQUE_STRIDE_OVERRIDES:
        all_tags.append(TECHNIQUE_STRIDE_OVERRIDES[base_tid])

    for tactic in tech["tactics"]:
        tag = TACTIC_TO_STRIDE.get(tactic)
        if tag and tag not in all_tags:
            all_tags.append(tag)

    primary = all_tags[0] if all_tags else ""
    return primary, all_tags


def map_single_cve(
    cve_id: str,
    nvd_cache: Dict[str, Any],
    capec_data: Dict[str, Any],
    attack_data: Dict[str, Any],
) -> Dict[str, Any]:
    cve_obj = nvd_cache[cve_id]
    raw_cwes = extract_cwes(cve_obj)
    valid_cwes = [c for c in raw_cwes if c.startswith("CWE-")]
    cvss = extract_cvss(cve_obj)

    capecs: List[str] = []
    for cwe in valid_cwes:
        for cid in capec_data["cwe_to_capecs"].get(cwe, []):
            if cid not in capecs:
                capecs.append(cid)

    tech_objs: List[Dict[str, Any]] = []
    seen_tids = set()
    for cid in capecs:
        for raw_tid in capec_data["capec_info"][cid]["attack_ids"]:
            resolved = resolve_attack_technique(raw_tid, attack_data)
            if resolved and resolved["id"] not in seen_tids:
                seen_tids.add(resolved["id"])
                tech_objs.append(resolved)

    tactics: List[str] = []
    stride_tags: List[str] = []
    for tech in tech_objs:
        for t in tech["tactics"]:
            if t not in tactics:
                tactics.append(t)
        primary_stride, _ = map_technique_to_stride(tech)
        if primary_stride and primary_stride not in stride_tags:
            stride_tags.append(primary_stride)

    ordered_tactics = [t for t in attack_data["ordered_tactics"] if t in tactics]

    if tech_objs:
        status = "mapped"
        failure_stage = ""
        reason = ""
    elif not valid_cwes:
        status = "unmapped"
        failure_stage = "hop1_nvd_cwe"
        reason = f"NVD reports {', '.join(raw_cwes) if raw_cwes else 'no CWE'} instead of a concrete CWE ID"
    elif not capecs:
        status = "unmapped"
        failure_stage = "hop2_cwe_capec"
        reason = f"No CAPEC v{capec_data['version']} pattern has Related_Weakness for {', '.join(valid_cwes)}"
    else:
        status = "unmapped"
        failure_stage = "hop3_capec_attack"
        reason = (
            f"Linked CAPEC patterns ({len(capecs)}: {', '.join(capecs[:5])}"
            f"{'...' if len(capecs) > 5 else ''}) have no ATT&CK Taxonomy_Mapping in CAPEC v{capec_data['version']}"
        )

    return {
        "vuln_id": cve_id,
        "entry_type": "cve",
        "cwe_ids": raw_cwes,
        "capec_ids": capecs,
        "attack_techniques": [
            {
                "id": t["id"],
                "name": t["name"],
                "tactics": t["tactics"],
                "primary_stride": map_technique_to_stride(t)[0],
                "violated_property": STRIDE_PROPERTIES.get(map_technique_to_stride(t)[0], ""),
            }
            for t in tech_objs
        ],
        "attack_tactics": ordered_tactics,
        "stride_tags": stride_tags,
        "violated_properties": [STRIDE_PROPERTIES[s] for s in stride_tags if s in STRIDE_PROPERTIES],
        "mapping_status": status,
        "failure_stage": failure_stage,
        "unmapped_reason": reason,
        **cvss,
    }


def map_misconfig(
    mc_id: str,
    capec_data: Dict[str, Any],
    attack_data: Dict[str, Any],
) -> Dict[str, Any]:
    capecs = [cid for cid in MISCONFIG_CAPECS.get(mc_id, []) if cid in capec_data["capec_info"]]
    tech_objs: List[Dict[str, Any]] = []
    seen_tids = set()
    for cid in capecs:
        for raw_tid in capec_data["capec_info"][cid]["attack_ids"]:
            resolved = resolve_attack_technique(raw_tid, attack_data)
            if resolved and resolved["id"] not in seen_tids:
                seen_tids.add(resolved["id"])
                tech_objs.append(resolved)

    tactics: List[str] = []
    stride_tags: List[str] = []
    for tech in tech_objs:
        for t in tech["tactics"]:
            if t not in tactics:
                tactics.append(t)
        primary_stride, _ = map_technique_to_stride(tech)
        if primary_stride and primary_stride not in stride_tags:
            stride_tags.append(primary_stride)

    ordered_tactics = [t for t in attack_data["ordered_tactics"] if t in tactics]
    return {
        "vuln_id": mc_id,
        "entry_type": "misconfiguration",
        "cwe_ids": [],
        "capec_ids": capecs,
        "attack_techniques": [
            {
                "id": t["id"],
                "name": t["name"],
                "tactics": t["tactics"],
                "primary_stride": map_technique_to_stride(t)[0],
                "violated_property": STRIDE_PROPERTIES.get(map_technique_to_stride(t)[0], ""),
            }
            for t in tech_objs
        ],
        "attack_tactics": ordered_tactics,
        "stride_tags": stride_tags,
        "violated_properties": [STRIDE_PROPERTIES[s] for s in stride_tags if s in STRIDE_PROPERTIES],
        "mapping_status": "mapped_via_capec" if tech_objs else "unmapped",
        "failure_stage": "",
        "unmapped_reason": "",
        "cvss_version": "",
        "cvss_score": None,
        "cvss_severity": "",
        "cvss_vector": "",
        "in_cisa_kev": False,
    }


def generate_attack_heatmap(summary: Dict[str, Any], out_path: Path) -> None:
    tactics = summary["ordered_tactics"]
    short_labels = [
        t.replace("Resource Development", "Resource\nDev.")
         .replace("Privilege Escalation", "Privilege\nEsc.")
         .replace("Defense Impairment", "Defense\nImpair.")
         .replace("Credential Access", "Credential\nAccess")
         .replace("Lateral Movement", "Lateral\nMov.")
         .replace("Command and Control", "Command &\nControl")
        for t in tactics
    ]

    unique_row = [summary["tactic_unique_technique_counts"][t] for t in tactics]
    inst_row = [summary["tactic_instance_technique_counts"][t] for t in tactics]
    overall_matrix = np.array([unique_row, inst_row], dtype=int)

    zone_counts = summary["zone_tactic_instance_counts"]
    zone_matrix = np.array(
        [[zone_counts.get(z, {}).get(t, 0) for t in tactics] for z in ZONE_ORDER],
        dtype=int,
    )

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(15, 7.2), gridspec_kw={"height_ratios": [1.3, 2.8]}, sharex=True
    )

    def draw_panel(ax: Any, mat: np.ndarray, ylabels: List[str], title: str) -> None:
        vmax = max(int(mat.max()), 1)
        ax.imshow(mat, cmap="YlOrRd", aspect="auto", vmin=0, vmax=vmax)
        ax.set_yticks(range(len(ylabels)))
        ax.set_yticklabels(ylabels, fontsize=10, fontweight="bold")
        ax.set_title(title, fontsize=11, fontweight="bold", pad=8, loc="left")
        ax.set_xticks(np.arange(-0.5, len(tactics), 1), minor=True)
        ax.set_yticks(np.arange(-0.5, len(ylabels), 1), minor=True)
        ax.grid(which="minor", color="#d0d0d0", linestyle="-", linewidth=0.8)
        ax.tick_params(which="minor", bottom=False, left=False)
        for i in range(mat.shape[0]):
            for j in range(mat.shape[1]):
                val = int(mat[i, j])
                color = "white" if val > vmax * 0.55 else ("#222222" if val > 0 else "#888888")
                ax.text(j, i, str(val), ha="center", va="center", color=color, fontsize=10, fontweight="bold")

    draw_panel(
        ax1,
        overall_matrix,
        ["Unique Techniques", "Host Instances"],
        "A. Network-Wide ATT&CK Tactic Coverage (Unique Techniques vs. Host-Vulnerability Instances)",
    )
    draw_panel(
        ax2,
        zone_matrix,
        ZONE_ORDER,
        "B. ATT&CK Technique Instances by Network Zone (6/22 CVEs + MC1/MC2 via Strict Cross-References)",
    )

    ax2.set_xticks(range(len(tactics)))
    ax2.set_xticklabels(short_labels, fontsize=9, rotation=25, ha="right")

    pv = summary["pinned_versions"]
    fig.suptitle(
        f"ACME Retail Network — MITRE ATT&CK v{pv['attack_enterprise_version']} Tactic Heatmap "
        f"(CAPEC v{pv['capec_version']}, NVD API v{pv['nvd_api']})",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def run_mapper(
    input_json: Path,
    nvd_cache_path: Path = DEFAULT_NVD_CACHE,
    capec_xml_path: Path = DEFAULT_CAPEC_XML,
    attack_json_path: Path = DEFAULT_ATTACK_JSON,
    out_dir: Path = DEFAULT_OUT_DIR,
) -> Dict[str, Any]:
    doc = load_json(input_json)
    validate_document(doc)

    cves = collect_unique_cves(doc)
    nvd_cache = load_or_fetch_nvd_cache(cves, nvd_cache_path)
    capec_data = load_capec_catalog(capec_xml_path)
    attack_data = load_attack_bundle(attack_json_path)

    unique_cve_rows = [map_single_cve(cve_id, nvd_cache, capec_data, attack_data) for cve_id in cves]
    cve_lookup = {r["vuln_id"]: r for r in unique_cve_rows}

    mc_rows: Dict[str, Dict[str, Any]] = {}
    host_rows: List[Dict[str, Any]] = []
    for host in doc["network"]["hosts"]:
        svc_ports = {s["name"]: s["port"] for s in host.get("services", [])}
        for vuln in host.get("vulnerabilities", []):
            base = cve_lookup[vuln["cve"]]
            svc_name = vuln["service"]
            port = svc_ports.get(svc_name, None)
            host_rows.append({
                "host_id": host["id"],
                "host_name": host["name"],
                "zone": host["zone"],
                "criticality": host["criticality"],
                "service": svc_name,
                "port": port,
                "exposure": "local" if port == 0 else "network",
                **base,
            })
        for mc in host.get("misconfigurations", []):
            mc_id = mc["id"]
            if mc_id not in mc_rows:
                mc_rows[mc_id] = map_misconfig(mc_id, capec_data, attack_data)
            svc_name = mc["service"]
            port = svc_ports.get(svc_name, None)
            host_rows.append({
                "host_id": host["id"],
                "host_name": host["name"],
                "zone": host["zone"],
                "criticality": host["criticality"],
                "service": svc_name,
                "port": port,
                "exposure": "local" if port == 0 else "network",
                **mc_rows[mc_id],
            })

    tactic_unique_techs: Dict[str, set] = {t: set() for t in attack_data["ordered_tactics"]}
    tactic_instance_hits: Dict[str, int] = {t: 0 for t in attack_data["ordered_tactics"]}
    zone_tactic_counts: Dict[str, Dict[str, int]] = {
        z: {t: 0 for t in attack_data["ordered_tactics"]} for z in ZONE_ORDER
    }

    for row in host_rows:
        for tech in row["attack_techniques"]:
            for t in tech["tactics"]:
                if t in tactic_unique_techs:
                    tactic_unique_techs[t].add(tech["id"])
                    tactic_instance_hits[t] += 1
                    if row["zone"] in zone_tactic_counts:
                        zone_tactic_counts[row["zone"]][t] += 1

    mapped_cves = [r for r in unique_cve_rows if r["mapping_status"] == "mapped"]
    unmapped_cves = [r for r in unique_cve_rows if r["mapping_status"] != "mapped"]
    stage_counts = Counter(r["failure_stage"] for r in unmapped_cves)

    summary = {
        "pinned_versions": {
            "nvd_api": "2.0",
            "capec_version": capec_data["version"],
            "capec_date": capec_data["date"],
            "attack_enterprise_version": attack_data["version"],
            "attack_tactics_count": len(attack_data["ordered_tactics"]),
        },
        "ordered_tactics": attack_data["ordered_tactics"],
        "unique_cves_total": len(unique_cve_rows),
        "unique_cves_mapped": len(mapped_cves),
        "unique_cves_unmapped": len(unmapped_cves),
        "unique_cves_mapped_pct": round(100.0 * len(mapped_cves) / len(unique_cve_rows), 1),
        "unmapped_by_stage": dict(stage_counts),
        "misconfigurations_total": len(mc_rows),
        "misconfigurations_mapped": sum(1 for r in mc_rows.values() if r["mapping_status"] == "mapped_via_capec"),
        "host_vulnerability_instances_total": len(host_rows),
        "tactic_unique_technique_counts": {t: len(tactic_unique_techs[t]) for t in attack_data["ordered_tactics"]},
        "tactic_instance_technique_counts": tactic_instance_hits,
        "zone_tactic_instance_counts": zone_tactic_counts,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    write_outputs(out_dir, host_rows, unique_cve_rows + list(mc_rows.values()), summary)
    generate_attack_heatmap(summary, out_dir / "attack_heatmap.png")
    return {"host_rows": host_rows, "unique_rows": unique_cve_rows + list(mc_rows.values()), "summary": summary}


def write_outputs(
    out_dir: Path,
    host_rows: List[Dict[str, Any]],
    unique_rows: List[Dict[str, Any]],
    summary: Dict[str, Any],
) -> None:
    host_csv_fields = [
        "host_id", "host_name", "zone", "criticality", "service", "port", "exposure",
        "entry_type", "vuln_id", "cvss_version", "cvss_score", "cvss_severity", "in_cisa_kev",
        "cwe_ids", "capec_ids", "attack_technique_ids", "attack_technique_names",
        "attack_tactics", "stride_tags", "violated_properties",
        "mapping_status", "failure_stage", "unmapped_reason",
    ]
    with (out_dir / "mapping_table.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=host_csv_fields)
        writer.writeheader()
        for r in host_rows:
            writer.writerow({
                "host_id": r["host_id"],
                "host_name": r["host_name"],
                "zone": r["zone"],
                "criticality": r["criticality"],
                "service": r["service"],
                "port": r["port"],
                "exposure": r["exposure"],
                "entry_type": r["entry_type"],
                "vuln_id": r["vuln_id"],
                "cvss_version": r["cvss_version"],
                "cvss_score": r["cvss_score"] if r["cvss_score"] is not None else "",
                "cvss_severity": r["cvss_severity"],
                "in_cisa_kev": r["in_cisa_kev"],
                "cwe_ids": "; ".join(r["cwe_ids"]),
                "capec_ids": "; ".join(r["capec_ids"]),
                "attack_technique_ids": "; ".join(t["id"] for t in r["attack_techniques"]),
                "attack_technique_names": "; ".join(f"{t['id']} ({t['name']})" for t in r["attack_techniques"]),
                "attack_tactics": "; ".join(r["attack_tactics"]),
                "stride_tags": "; ".join(r["stride_tags"]),
                "violated_properties": "; ".join(r["violated_properties"]),
                "mapping_status": r["mapping_status"],
                "failure_stage": r["failure_stage"],
                "unmapped_reason": r["unmapped_reason"],
            })

    cve_csv_fields = [
        "entry_type", "vuln_id", "cvss_score", "cvss_severity", "in_cisa_kev",
        "cwe_ids", "capec_count", "attack_technique_ids", "attack_tactics",
        "stride_tags", "mapping_status", "failure_stage", "unmapped_reason",
    ]
    with (out_dir / "cve_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=cve_csv_fields)
        writer.writeheader()
        for r in unique_rows:
            writer.writerow({
                "entry_type": r["entry_type"],
                "vuln_id": r["vuln_id"],
                "cvss_score": r["cvss_score"] if r["cvss_score"] is not None else "",
                "cvss_severity": r["cvss_severity"],
                "in_cisa_kev": r["in_cisa_kev"],
                "cwe_ids": "; ".join(r["cwe_ids"]),
                "capec_count": len(r["capec_ids"]),
                "attack_technique_ids": "; ".join(t["id"] for t in r["attack_techniques"]),
                "attack_tactics": "; ".join(r["attack_tactics"]),
                "stride_tags": "; ".join(r["stride_tags"]),
                "mapping_status": r["mapping_status"],
                "failure_stage": r["failure_stage"],
                "unmapped_reason": r["unmapped_reason"],
            })

    (out_dir / "mapping_table.json").write_text(
        json.dumps(host_rows, indent=2), encoding="utf-8"
    )
    (out_dir / "mapper_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Task 3: Attack library mapper")
    parser.add_argument("input_json", nargs="?", default="network.json")
    parser.add_argument("--nvd-cache", default=str(DEFAULT_NVD_CACHE))
    parser.add_argument("--capec-xml", default=str(DEFAULT_CAPEC_XML))
    parser.add_argument("--attack-json", default=str(DEFAULT_ATTACK_JSON))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    args = parser.parse_args()

    res = run_mapper(
        input_json=Path(args.input_json),
        nvd_cache_path=Path(args.nvd_cache),
        capec_xml_path=Path(args.capec_xml),
        attack_json_path=Path(args.attack_json),
        out_dir=Path(args.out_dir),
    )
    s = res["summary"]
    print(f"[OK] Generati i file e la heatmap in {args.out_dir}/")
    for r in res["unique_rows"]:
        if r["attack_techniques"]:
            techs = ", ".join(f"{t['id']} ({t['primary_stride']})" for t in r["attack_techniques"])
            print(f"  {r['vuln_id']}: {techs}")


if __name__ == "__main__":
    main()