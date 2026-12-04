#!/usr/bin/env python3
"""Enumerate feasible STRIDE threats per DFD element (Task 2).

Usage:
    python3 script/stride.py network.json

Outputs (by default) are written to ``output/stride/``:
* ``threat_table.csv``
* ``threat_table.json``
* ``stride_summary.json``
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from generate_dfd import build_dfd_view
from loader import load_json, validate_document
from model import build_system_graph
from reachability import build_reachability

# Map each STRIDE category to its violated security property 
STRIDE_PROPERTIES = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-Repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}

ENCRYPTED_PROTOCOLS = {"HTTPS", "SSH", "SFTP"}

# Translate each CVE ID from network.json into its concrete attacker capability
# so STRIDE rules know which threat categories that CVE actually enables
CVE_CAPABILITIES: Dict[str, Set[str]] = {
    "CVE-2021-41773": {"rce", "file_read"},
    "CVE-2021-26855": {"rce", "auth_bypass"},
    "CVE-2019-11510": {"file_read", "cred_exposure"},
    "CVE-2011-2523": {"rce", "auth_bypass"},
    "CVE-2017-0144": {"rce"},
    "CVE-2019-0708": {"rce"},
    "CVE-2021-4034": {"lpe"},
    "CVE-2021-34527": {"rce"},
    "CVE-2021-3156": {"lpe"},
    "CVE-2020-1472": {"auth_bypass", "domain_takeover"},
    "CVE-2017-7494": {"rce"},
    "CVE-2022-26134": {"rce"},
    "CVE-2021-22205": {"rce"},
    "CVE-2017-5638": {"rce"},
    "CVE-2022-0847": {"lpe"},
    "CVE-2021-44228": {"rce", "log_tamper"},
    "CVE-2012-2122": {"auth_bypass"},
    "CVE-2016-5195": {"lpe"},
    "CVE-2022-22965": {"rce"},
    "CVE-2018-7600": {"rce"},
    "CVE-2018-15473": {"user_enum"},
    "CVE-2021-43798": {"file_read"},
}

GOAL_HOSTS = {"H20", "H13", "H21"}


def make_threat(
    element: str,
    element_id: str,
    element_type: str,
    category: str,
    description: str,
    trust_boundary_crossed: str,
    zone: str,
    severity: str,
    evidence: str,
) -> Dict[str, Any]:
    """Build a normalized threat record (ID assigned after deterministic sorting)."""
    return {
        "id": "",
        "element": element,
        "element_id": element_id,
        "element_type": element_type,
        "stride_category": category,
        "violated_property": STRIDE_PROPERTIES[category],
        "description": description,
        "trust_boundary_crossed": trust_boundary_crossed,
        "zone": zone,
        "severity": severity,
        "evidence": evidence,
    }

# Merge Task 1 DFD elements and reachability with network.json CVEs, misconfigs, and assets
# Gives each host one complete profile before running STRIDE checks
def build_host_context(
    data: Mapping[str, Any],
    dfd_view: Mapping[str, Any],
    reachability: Mapping[str, Any],
) -> Dict[str, Dict[str, Any]]:
    """Collect vulnerabilities, misconfigs, assets, trusts, and inbound reachability per host."""
    hosts_raw = {host["id"]: host for host in data["network"]["hosts"]}
    entry_hosts = {
        scenario["entry_host"]
        for scenario in data.get("attacker_scenarios", [])
        if scenario.get("entry_host")
    }
    matrix = reachability["matrix"]

    inbound_trusts: Dict[str, List[Dict[str, Any]]] = {hid: [] for hid in hosts_raw}
    outbound_trusts: Dict[str, List[Dict[str, Any]]] = {hid: [] for hid in hosts_raw}
    for trust in dfd_view["trust_relations"]:
        src = trust["source"].split(":", 1)[1]
        dst = trust["target"].split(":", 1)[1]
        outbound_trusts[src].append(trust)
        inbound_trusts[dst].append(trust)

    # Check which hosts are allowed by firewall rules to send logs to H19:5044
    can_log_to_h19 = {
        src_id
        for src_id, row in matrix.items()
        if src_id != "H19" and any(s["port"] == 5044 for s in row["H19"]["services"])
    }

    context: Dict[str, Dict[str, Any]] = {}
    for host_id, host in sorted(hosts_raw.items()):
        element_id = "host:{}".format(host_id)
        element = dfd_view["elements"][element_id]

        reachable_from: Dict[str, List[Dict[str, Any]]] = {}
        reacher_zones: Set[str] = set()
        for src_id, row in matrix.items():
            if src_id == host_id:
                continue
            services = row[host_id]["services"]
            if services:
                reachable_from[src_id] = services
                src_zone = "internet" if src_id == "internet" else hosts_raw[src_id]["zone"]
                reacher_zones.add(src_zone)

        services_by_name = {svc["name"]: svc for svc in host.get("services", [])}
        enriched_vulns = []
        for vuln in host.get("vulnerabilities", []):
            svc = services_by_name[vuln["service"]]
            enriched_vulns.append(
                {
                    "cve": vuln["cve"],
                    "service": vuln["service"],
                    "port": svc["port"],
                    "network_exposed": svc["port"] != 0,
                    "capabilities": CVE_CAPABILITIES.get(vuln["cve"], set()),
                }
            )

        context[host_id] = {
            "element_id": element_id,
            "dfd_type": element["type"],
            "name": host["name"],
            "zone": host["zone"],
            "criticality": host["criticality"],
            "services": host.get("services", []),
            "network_services": [s for s in host.get("services", []) if s["port"] != 0],
            "vulnerabilities": enriched_vulns,
            "misconfigurations": host.get("misconfigurations", []),
            "accounts": host.get("accounts", []),
            "data_assets": host.get("data_assets", []),
            "inbound_trusts": inbound_trusts[host_id],
            "outbound_trusts": outbound_trusts[host_id],
            "reachable_from": reachable_from,
            "reacher_zones": sorted(reacher_zones),
            "internet_exposed": "internet" in reachable_from,
            "is_entry_host": host_id in entry_hosts,
            "can_log_to_h19": host_id in can_log_to_h19,
        }
    return context


def describe_boundary(
    host_zone: str,
    reacher_zones: List[str],
    extra_zones: Optional[Set[str]] = None,
) -> str:
    """Summarize which trust boundaries are crossed to reach an element."""
    sources = set(reacher_zones)
    if extra_zones:
        sources.update(extra_zones)
    cross_zones = sorted(z for z in sources if z != host_zone)
    if cross_zones:
        return "{} -> {}".format(", ".join(cross_zones), host_zone)
    if host_zone in sources:
        return "none (intra-zone: {})".format(host_zone)
    return "local"


# Generate Spoofing and Repudiation threats for the 3 external entities from dfd_view
def elicit_external_entity_threats(
    dfd_view: Mapping[str, Any],
    host_ctx: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Enumerate feasible S and R threats for external entities (Slide 19: S, R)."""
    threats: List[Dict[str, Any]] = []
    flows_by_ext: Dict[str, List[Dict[str, Any]]] = {}
    for flow in dfd_view["data_flows"]:
        if flow["source"].startswith("external:"):
            flows_by_ext.setdefault(flow["source"], []).append(flow)

    for element_id, element in sorted(dfd_view["elements"].items()):
        if element["type"] != "external_entity":
            continue

        ext_flows = flows_by_ext.get(element_id, [])
        targets = ", ".join(
            "{} ({})".format(f["target"].split(":", 1)[1], f["protocol"])
            for f in ext_flows
        )
        dst_zones = sorted({
            host_ctx[f["target"].split(":", 1)[1]]["zone"]
            for f in ext_flows
            if f["target"].startswith("host:")
        })
        boundary = "internet -> {}".format("/".join(dst_zones)) if dst_zones else "internet"
        label = "{} ({})".format(element["name"], element["source_id"])

        spoof_sev = "High" if element["source_id"] in {"ext-employee", "ext-partner"} else "Medium"
        extra_reason = ""
        if element["source_id"] == "ext-employee":
            extra_reason = " (aggravated by CVE-2019-11510 on H04 exposing vpn-credentials)"
        elif element["source_id"] == "ext-partner":
            extra_reason = " (aggravated by cleartext FTP authentication on H05)"

        threats.append(
            make_threat(
                element=label,
                element_id=element_id,
                element_type="external_entity",
                category="Spoofing",
                description="External attacker impersonates {} when interacting with {}{}.".format(
                    element["name"], targets, extra_reason
                ),
                trust_boundary_crossed=boundary,
                zone="internet",
                severity=spoof_sev,
                evidence="flows: {}".format(",".join(f["id"] for f in ext_flows)),
            )
        )
        threats.append(
            make_threat(
                element=label,
                element_id=element_id,
                element_type="external_entity",
                category="Repudiation",
                description="{} can deny actions or requests sent to {} across the perimeter boundary.".format(
                    element["name"], targets
                ),
                trust_boundary_crossed=boundary,
                zone="internet",
                severity="Low",
                evidence="flows: {}".format(",".join(f["id"] for f in ext_flows)),
            )
        )

    return threats


# Generate Tampering, Info Disclosure, and DoS threats for the 10 DFD data flows
# Excludes unresolved SSH flows (F5-F7) and passive sniffing/tampering on HTTPS flows (F1, F9)
def elicit_data_flow_threats(
    dfd_view: Mapping[str, Any],
    host_ctx: Mapping[str, Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Enumerate feasible T, I, D threats for data flows (Slide 19: T, I, D)."""
    threats: List[Dict[str, Any]] = []
    exclusions: List[Dict[str, str]] = []

    for flow in sorted(dfd_view["data_flows"], key=lambda item: item["id"]):
        src_raw = flow["source"]
        dst_raw = flow["target"]
        src_short = src_raw.split(":", 1)[1]
        dst_short = dst_raw.split(":", 1)[1]

        src_zone = "internet" if src_raw.startswith("external:") else host_ctx[src_short]["zone"]
        dst_zone = host_ctx[dst_short]["zone"]
        boundary = (
            "{} -> {}".format(src_zone, dst_zone)
            if src_zone != dst_zone
            else "none (intra-zone: {})".format(src_zone)
        )
        label = "flow:{} ({} -> {}, {} {})".format(
            flow["id"], src_short, dst_short, flow["protocol"], flow["data"]
        )

        # Skip unresolved flows (F5, F6, F7) because destination DBs do not expose SSH
        if not flow["resolved_service"]:
            for category in ("Tampering", "Information Disclosure", "Denial of Service"):
                exclusions.append(
                    {
                        "element": label,
                        "category": category,
                        "reason": "Destination {} does not expose a matching {} service (unresolved flow {}).".format(
                            dst_short, flow["protocol"], flow["id"]
                        ),
                    }
                )
            continue

        protocol_upper = flow["protocol"].upper()
        dst_crit = host_ctx[dst_short]["criticality"]
        high_impact = dst_crit >= 4

        # Skip passive wire sniffing/tampering for encrypted protocols (HTTPS on F1, F9)
        if protocol_upper in ENCRYPTED_PROTOCOLS:
            for category in ("Tampering", "Information Disclosure"):
                exclusions.append(
                    {
                        "element": label,
                        "category": category,
                        "reason": "Flow {} uses encrypted transport ({}), preventing passive wire sniffing/tampering.".format(
                            flow["id"], flow["protocol"]
                        ),
                    }
                )
        else:
            # Cleartext/non-TLS flows (F2, F3, F4, F8, F10) are vulnerable to Tampering and Info Disclosure
            flow_sev = "High" if high_impact or flow["data"] in {"customer-records", "invoices", "order-requests"} else "Medium"
            threats.append(
                make_threat(
                    element=label,
                    element_id="flow:{}".format(flow["id"]),
                    element_type="data_flow",
                    category="Tampering",
                    description="Unencrypted {} traffic carrying '{}' from {} to {} can be modified in transit across {}.".format(
                        flow["protocol"], flow["data"], src_short, dst_short, boundary
                    ),
                    trust_boundary_crossed=boundary,
                    zone="{}->{}".format(src_zone, dst_zone),
                    severity=flow_sev,
                    evidence="flow:{}, cleartext_protocol:{}".format(flow["id"], flow["protocol"]),
                )
            )
            threats.append(
                make_threat(
                    element=label,
                    element_id="flow:{}".format(flow["id"]),
                    element_type="data_flow",
                    category="Information Disclosure",
                    description="Unencrypted {} traffic carrying '{}' from {} to {} can be sniffed/intercepted.".format(
                        flow["protocol"], flow["data"], src_short, dst_short
                    ),
                    trust_boundary_crossed=boundary,
                    zone="{}->{}".format(src_zone, dst_zone),
                    severity=flow_sev,
                    evidence="flow:{}, cleartext_protocol:{}".format(flow["id"], flow["protocol"]),
                )
            )

        # Denial of Service remains feasible for every active, service-reachable flow
        dos_sev = "High" if src_zone == "internet" and high_impact else "Medium"
        threats.append(
            make_threat(
                element=label,
                element_id="flow:{}".format(flow["id"]),
                element_type="data_flow",
                category="Denial of Service",
                description="Flooding or disrupting {} traffic ('{}') from {} to {} degrades availability of {}.".format(
                    flow["protocol"], flow["data"], src_short, dst_short, dst_short
                ),
                trust_boundary_crossed=boundary,
                zone="{}->{}".format(src_zone, dst_zone),
                severity=dos_sev,
                evidence="flow:{}, resolved_service:true".format(flow["id"]),
            )
        )

    return threats, exclusions

# Assign Critical/High/Medium/Low severity using criticality, exposure, and goal impact
# Hosts directly tied to goals G1/G2/G3 (or root trust enablers like H11) score Critical
def host_severity(ctx: Mapping[str, Any], category: str, has_direct_exploit: bool) -> str:
    """Compute transparent severity from criticality, exposure, goal impact, and privilege."""
    crit = ctx["criticality"]
    is_goal_or_enabler = ctx["element_id"].split(":", 1)[1] in GOAL_HOSTS or any(
        t["target"].split(":", 1)[1] in GOAL_HOSTS and t["grants"] == "root"
        for t in ctx["outbound_trusts"]
    )
    if has_direct_exploit and (
        crit == 5
        or (ctx["internet_exposed"] and crit >= 4)
        or (is_goal_or_enabler and category in {"Spoofing", "Elevation of Privilege", "Information Disclosure"})
    ):
        return "Critical"
    if has_direct_exploit and (crit >= 3 or ctx["internet_exposed"]):
        return "High"
    if crit >= 4 or ctx["internet_exposed"]:
        return "Medium"
    return "Low"


# Evaluate all 24 Processes and 3 Data Stores against STRIDE rules with real feasibility checks
# Excludes unreachable hosts (H09) and prevents fake CVE threats on clean hosts (H02, H06, H22)
def elicit_host_threats(
    host_ctx: Mapping[str, Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Enumerate feasible STRIDE threats for Processes (S,T,R,I,D,E) and Data Stores (T,R,I,D + targeted S/E)."""
    threats: List[Dict[str, Any]] = []
    exclusions: List[Dict[str, str]] = []

    for host_id, ctx in sorted(host_ctx.items()):
        label = "{} ({})".format(ctx["name"], host_id)
        dfd_type = ctx["dfd_type"]
        zone = ctx["zone"]
        vulns = ctx["vulnerabilities"]
        misconfigs = ctx["misconfigurations"]
        inbound_trusts = ctx["inbound_trusts"]
        net_services = ctx["network_services"]
        reachers = ctx["reachable_from"]

        # Skip hosts with 0 reachable services, 0 inbound trusts, and not an attacker entry host (H09)
        if not reachers and not inbound_trusts and not ctx["is_entry_host"]:
            exclusions.append(
                {
                    "element": label,
                    "category": "All STRIDE",
                    "reason": "Host has 0 network-exposed services, 0 inbound reachability, 0 inbound trusts, and is not an attacker entry host (local port-0 CVEs are unreachable).",
                }
            )
            continue

        trust_src_zones = {
            host_ctx[t["source"].split(":", 1)[1]]["zone"]
            for t in inbound_trusts
        }
        boundary = describe_boundary(zone, ctx["reacher_zones"], trust_src_zones)

        # Split host CVEs into remote network vectors vs local-only (port 0) privilege escalations
        remote_rce = [v for v in vulns if v["network_exposed"] and "rce" in v["capabilities"]]
        remote_auth_bypass = [v for v in vulns if v["network_exposed"] and "auth_bypass" in v["capabilities"]]
        remote_file_read = [v for v in vulns if v["network_exposed"] and "file_read" in v["capabilities"]]
        cred_exposure = [v for v in vulns if v["network_exposed"] and "cred_exposure" in v["capabilities"]]
        user_enum = [v for v in vulns if v["network_exposed"] and "user_enum" in v["capabilities"]]
        local_lpe = [v for v in vulns if not v["network_exposed"] and "lpe" in v["capabilities"]]

        # S: SPOOFING 
        # Feasible only with weak/default auth (MC1/MC2), auth-bypass/cred-leak CVEs, or inbound trusts
        spoof_reasons: List[str] = []
        spoof_evidence: List[str] = []
        for mc in misconfigs:
            spoof_reasons.append("misconfiguration {} ({})".format(mc["id"], mc["description"]))
            spoof_evidence.append(mc["id"])
        for v in remote_auth_bypass + cred_exposure:
            spoof_reasons.append("{} on {}:{}".format(v["cve"], v["service"], v["port"]))
            spoof_evidence.append(v["cve"])
        for v in user_enum:
            spoof_reasons.append("username enumeration {} on {}:{}".format(v["cve"], v["service"], v["port"]))
            spoof_evidence.append(v["cve"])
        for t in inbound_trusts:
            src_h = t["source"].split(":", 1)[1]
            spoof_reasons.append("stolen/abused {} via {} from {}".format(t["trust_type"], t["id"], src_h))
            spoof_evidence.append(t["id"])

        spoof_reasons = list(dict.fromkeys(spoof_reasons))
        if dfd_type == "data_store" and not spoof_reasons:
            exclusions.append(
                {
                    "element": label,
                    "category": "Spoofing",
                    "reason": "Per Slide 19, Spoofing is not applied to Data Stores without authentication-bypass CVEs or inbound credential trusts.",
                }
            )
        elif spoof_reasons:
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Spoofing",
                    description="Attacker impersonates a legitimate user or service on {} exploiting {}.".format(
                        host_id, "; ".join(spoof_reasons)
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=host_severity(ctx, "Spoofing", has_direct_exploit=True),
                    evidence=", ".join(sorted(set(spoof_evidence))),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Spoofing",
                    "reason": "No authentication bypass, weak default/password misconfiguration, or inbound credential trust targets {}.".format(host_id),
                }
            )

        # T: TAMPERING 
        # Feasible with remote RCE/auth-bypass CVEs, or on Data Stores via compromised reachable peers
        tamper_reasons: List[str] = []
        tamper_evidence: List[str] = []
        for v in remote_rce + remote_auth_bypass:
            tamper_reasons.append("{} on {}:{}".format(v["cve"], v["service"], v["port"]))
            tamper_evidence.append(v["cve"])
        if dfd_type == "data_store" and not tamper_reasons and reachers:
            tamper_reasons.append("authorized-port access ({}) from reachable peers ({}) if a peer is compromised".format(
                ", ".join("{}:{}".format(s["name"], s["port"]) for s in net_services),
                ", ".join(sorted(reachers)),
            ))
            tamper_evidence.append("reachability:{}".format(",".join(sorted(reachers))))

        tamper_reasons = list(dict.fromkeys(tamper_reasons))
        if tamper_reasons:
            has_exploit = bool(remote_rce or remote_auth_bypass)
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Tampering",
                    description="Unauthorized modification of code, configuration, or stored data ({}) on {} via {}.".format(
                        ", ".join(ctx["data_assets"]) or "host files", host_id, "; ".join(tamper_reasons)
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=host_severity(ctx, "Tampering", has_direct_exploit=has_exploit),
                    evidence=", ".join(sorted(set(tamper_evidence))),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Tampering",
                    "reason": "Host {} has no remote code execution or write-capable vulnerability.".format(host_id),
                }
            )

        # R: REPUDIATION
        # Feasible when central logs can be tampered (H19), credentials are shared, or DMZ lacks a path to H19
        rep_reasons: List[str] = []
        rep_evidence: List[str] = []
        if any("log_tamper" in v["capabilities"] for v in vulns):
            rep_reasons.append("CVE-2021-44228 compromises central audit-logs on log-server")
            rep_evidence.append("CVE-2021-44228")
        if misconfigs:
            rep_reasons.append("shared/weak authentication ({}) breaks individual accountability".format(
                ",".join(mc["id"] for mc in misconfigs)
            ))
            rep_evidence.extend(mc["id"] for mc in misconfigs)
        if inbound_trusts or remote_auth_bypass:
            if not ctx["can_log_to_h19"]:
                rep_reasons.append("shared trust/auth-bypass access without firewall path to central log-server H19:5044")
            else:
                rep_reasons.append("shared trust/auth-bypass credentials mask true actor identity")
            rep_evidence.extend(t["id"] for t in inbound_trusts)
            rep_evidence.extend(v["cve"] for v in remote_auth_bypass)
        if ctx["internet_exposed"] and vulns and not ctx["can_log_to_h19"]:
            rep_reasons.append("Internet-exposed DMZ host cannot forward logs to H19:5044 (blocked by inter-zone default deny)")
            rep_evidence.append("no-log-rule-to-H19")

        if rep_reasons:
            rep_sev = "High" if any("log_tamper" in v["capabilities"] for v in vulns) or host_id in GOAL_HOSTS else "Medium"
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Repudiation",
                    description="Malicious actions on {} can be denied or hidden because {}.".format(
                        host_id, "; ".join(rep_reasons)
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=rep_sev,
                    evidence=", ".join(sorted(set(rep_evidence))),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Repudiation",
                    "reason": "No specific audit-log compromise, shared default credentials, or unlogged external transaction gap identified on {}.".format(host_id),
                }
            )

        # I: INFORMATION DISCLOSURE 
        # Feasible only if the host stores data_assets AND has a reachable leak, trust, or LPE path
        info_reasons: List[str] = []
        info_evidence: List[str] = []
        for v in remote_file_read + remote_auth_bypass + remote_rce + user_enum:
            info_reasons.append("{} on {}:{}".format(v["cve"], v["service"], v["port"]))
            info_evidence.append(v["cve"])
        for mc in misconfigs:
            info_reasons.append("unauthorized access via {} ({})".format(mc["id"], mc["description"]))
            info_evidence.append(mc["id"])
        for t in inbound_trusts:
            src_h = t["source"].split(":", 1)[1]
            info_reasons.append("credential/key trust {} from {}".format(t["id"], src_h))
            info_evidence.append(t["id"])
        if ctx["data_assets"] and (
            info_reasons
            or (dfd_type == "data_store" and reachers)
            or (local_lpe and reachers)
        ):
            if not info_reasons and dfd_type == "data_store":
                info_reasons.append("database service reachable from peers ({}) if a peer is compromised".format(
                    ", ".join(sorted(reachers))
                ))
                info_evidence.append("reachability:{}".format(",".join(sorted(reachers))))
            elif not info_reasons and local_lpe:
                info_reasons.append("sensitive assets readable after local privilege escalation via {}".format(
                    ", ".join(v["cve"] for v in local_lpe)
                ))
                info_evidence.extend(v["cve"] for v in local_lpe)
            elif local_lpe:
                info_evidence.extend(v["cve"] for v in local_lpe)

        info_reasons = list(dict.fromkeys(info_reasons))
        if info_reasons and ctx["data_assets"]:
            has_exploit = bool(vulns or misconfigs or inbound_trusts)
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Information Disclosure",
                    description="Unauthorized disclosure of assets [{}] stored on {} via {}.".format(
                        ", ".join(ctx["data_assets"]), host_id, "; ".join(info_reasons)
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=host_severity(ctx, "Information Disclosure", has_direct_exploit=has_exploit),
                    evidence=", ".join(sorted(set(info_evidence))),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Information Disclosure",
                    "reason": "Host {} stores no sensitive assets or lacks a reachable disclosure vector.".format(host_id),
                }
            )

        # D: DENIAL OF SERVICE 
        # Feasible whenever the host exposes at least one network service (port != 0) to reachable sources
        if net_services and reachers:
            svc_list = ", ".join("{}:{}".format(s["name"], s["port"]) for s in net_services)
            if ctx["internet_exposed"]:
                dos_sev = "High" if ctx["criticality"] >= 3 else "Medium"
            else:
                dos_sev = "Medium" if ctx["criticality"] >= 4 else "Low"
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Denial of Service",
                    description="Service disruption or resource exhaustion against exposed service(s) [{}] on {} from reachable sources ({}).".format(
                        svc_list, host_id, ", ".join(sorted(reachers))
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=dos_sev,
                    evidence="services:{}; reachers:{}".format(svc_list, len(reachers)),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Denial of Service",
                    "reason": "No network-exposed service reachable on {}.".format(host_id),
                }
            )

        # E: ELEVATION OF PRIVILEGE 
        # Feasible via remote RCE/auth-bypass, local LPE on reachable hosts, misconfigs, or inbound trusts
        # Excluded on fully patched Data Store H22 (0 CVEs, 0 inbound trusts)
        eop_reasons: List[str] = []
        eop_evidence: List[str] = []
        for v in remote_rce + remote_auth_bypass:
            eop_reasons.append("remote exploitation of {} on {}:{}".format(v["cve"], v["service"], v["port"]))
            eop_evidence.append(v["cve"])
        for v in local_lpe:
            if reachers or ctx["is_entry_host"]:
                entry_via = ", ".join("{}:{}".format(s["name"], s["port"]) for s in net_services) or "entry-host"
                eop_reasons.append("local privilege escalation {} ({}, port 0) after foothold via {}".format(
                    v["cve"], v["service"], entry_via
                ))
                eop_evidence.append(v["cve"])
        for mc in misconfigs:
            eop_reasons.append("privileged/admin access via {} ({})".format(mc["id"], mc["description"]))
            eop_evidence.append(mc["id"])
        for t in inbound_trusts:
            src_h = t["source"].split(":", 1)[1]
            eop_reasons.append("trust abuse {} from {} granting '{}' privilege".format(
                t["id"], src_h, t["grants"]
            ))
            eop_evidence.append(t["id"])

        eop_reasons = list(dict.fromkeys(eop_reasons))
        if dfd_type == "data_store" and not (local_lpe or remote_auth_bypass or inbound_trusts):
            exclusions.append(
                {
                    "element": label,
                    "category": "Elevation of Privilege",
                    "reason": "Per Slide 19, EoP is excluded on fully patched Data Store {} (0 CVEs, 0 inbound trusts).".format(host_id),
                }
            )
        elif eop_reasons:
            threats.append(
                make_threat(
                    element=label,
                    element_id=ctx["element_id"],
                    element_type=dfd_type,
                    category="Elevation of Privilege",
                    description="Attacker gains unauthorized or elevated privileges on {} via {}.".format(
                        host_id, "; ".join(eop_reasons)
                    ),
                    trust_boundary_crossed=boundary,
                    zone=zone,
                    severity=host_severity(ctx, "Elevation of Privilege", has_direct_exploit=True),
                    evidence=", ".join(sorted(set(eop_evidence))),
                )
            )
        else:
            exclusions.append(
                {
                    "element": label,
                    "category": "Elevation of Privilege",
                    "reason": "No RCE, LPE, privilege-granting misconfiguration, or inbound trust relation exists on {}.".format(host_id),
                }
            )

    return threats, exclusions

# Sort threats by severity (Critical -> Low) and element ID, then assign sequential TH-xxx IDs
def assign_ids(threats: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort threats deterministically and assign TH-001, TH-002, ... IDs."""
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    ordered = sorted(
        threats,
        key=lambda t: (severity_rank[t["severity"]], t["element_id"], t["stride_category"]),
    )
    for index, threat in enumerate(ordered, start=1):
        threat["id"] = "TH-{:03d}".format(index)
    return ordered

# Run the full Task 2 pipeline (Task 1 models + external/flow/host STRIDE checks) and summarize results
def build_stride_analysis(data: Mapping[str, Any]) -> Dict[str, Any]:
    """Run complete STRIDE elicitation and return threats, exclusions, and summary."""
    graph = build_system_graph(data)
    dfd_view = build_dfd_view(graph)
    reachability = build_reachability(data)
    host_ctx = build_host_context(data, dfd_view, reachability)

    ext_threats = elicit_external_entity_threats(dfd_view, host_ctx)
    flow_threats, flow_exclusions = elicit_data_flow_threats(dfd_view, host_ctx)
    host_threats, host_exclusions = elicit_host_threats(host_ctx)

    threats = assign_ids(ext_threats + flow_threats + host_threats)
    exclusions = flow_exclusions + host_exclusions

    stride_counts = Counter(t["stride_category"] for t in threats)
    severity_counts = Counter(t["severity"] for t in threats)

    summary = {
        "network_name": data["metadata"].get("name"),
        "total_feasible_threats": len(threats),
        "total_excluded_checks": len(exclusions),
        "covered_dfd_elements": len({t["element_id"] for t in threats}),
        "by_stride_category": {
            cat: stride_counts[cat] for cat in STRIDE_PROPERTIES if stride_counts[cat]
        },
        "by_element_type": dict(sorted(Counter(t["element_type"] for t in threats).items())),
        "by_severity": {
            sev: severity_counts[sev]
            for sev in ("Critical", "High", "Medium", "Low")
            if severity_counts[sev]
        },
        "by_zone": dict(sorted(Counter(t["zone"] for t in threats).items())),
    }

    return {
        "model": {
            "method": "STRIDE-per-element (Slide 19) with feasibility filtering",
            "data_store_extension": "S/E extended only to data stores with real auth-bypass/LPE CVEs or inbound trusts (H20, H21); excluded on fully patched H22.",
        },
        "summary": summary,
        "threats": threats,
        "exclusions": exclusions,
    }

# Write threat_table.csv, threat_table.json, and stride_summary.json into output/stride/
def export_stride(result: Mapping[str, Any], output_dir: Path) -> None:
    """Export threat table as CSV and JSON plus summary JSON."""
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / "threat_table.csv"
    fieldnames = (
        "id",
        "element",
        "stride_category",
        "violated_property",
        "description",
        "trust_boundary_crossed",
        "element_type",
        "zone",
        "severity",
        "evidence",
    )
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for threat in result["threats"]:
            writer.writerow({field: threat[field] for field in fieldnames})

    (output_dir / "threat_table.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "stride_summary.json").write_text(
        json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8"
    )

# CLI entry point: validate network.json, run STRIDE elicitation, export files, and print summary
def main() -> int:
    parser = argparse.ArgumentParser(description="Task 2 STRIDE threat elicitation.")
    parser.add_argument("input", type=Path, help="path to network.json")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output/stride"),
        help="directory for STRIDE threat table exports",
    )
    args = parser.parse_args()

    try:
        data = load_json(args.input)
    except ValueError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    report, _ = validate_document(data)
    if not report.valid:
        print("ERROR: input validation failed: {}".format("; ".join(report.errors)), file=sys.stderr)
        return 1

    result = build_stride_analysis(data)
    export_stride(result, args.output_dir)
    summary = result["summary"]

    print("STRIDE threat table generated successfully.")
    print("Total feasible threats: {}".format(summary["total_feasible_threats"]))
    print("Total excluded non-feasible checks: {}".format(summary["total_excluded_checks"]))
    print("By STRIDE category: {}".format(summary["by_stride_category"]))
    print("By severity: {}".format(summary["by_severity"]))
    print("Exports written to {}".format(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())