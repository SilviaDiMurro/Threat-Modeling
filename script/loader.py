#!/usr/bin/env python3
"""Load and validate the HW3 network model.

Usage:
    python3 script/loader.py network.json

The script writes a machine-readable validation report and inventory summary to
output/inventory by default. It uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


# Data-flow protocols identify an application service, not necessarily its default
# port: e.g. HTTP may legitimately run on H17:8080 or H27:3000.
PROTOCOL_SERVICE_NAMES = {
    "HTTP": {"http"},
    "HTTPS": {"https"},
    "FTP": {"ftp"},
    "SSH": {"ssh"},
    "MYSQL": {"mysql"},
    "POSTGRESQL": {"postgres"},
    "DNS": {"dns"},
    "SMTP": {"smtp"},
    "SMB": {"smb"},
    "RDP": {"rdp"},
}
VALID_PRIVILEGES = {"none", "user", "root"}


class ValidationReport:
    """Collect validation errors and non-blocking warnings."""

    def __init__(self) -> None:
        self.errors: List[str] = []
        self.warnings: List[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warning(self, message: str) -> None:
        self.warnings.append(message)

    @property
    def valid(self) -> bool:
        return not self.errors

    def as_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": self.errors,
            "warnings": self.warnings,
        }


def load_json(path: Path) -> Dict[str, Any]:
    """Read a JSON object or raise a readable ValueError."""
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise ValueError("input file not found: {}".format(path)) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON at line {}, column {}: {}".format(
                exc.lineno, exc.colno, exc.msg
            )
        ) from exc
    except OSError as exc:
        raise ValueError("cannot read {}: {}".format(path, exc)) from exc

    if not isinstance(data, dict):
        raise ValueError("the JSON root must be an object")
    return data


def get_list(container: Dict[str, Any], key: str, report: ValidationReport, context: str) -> List[Any]:
    """Return a list field, recording an error when it is absent or invalid."""
    value = container.get(key)
    if not isinstance(value, list):
        report.error("{} must contain a list field '{}'".format(context, key))
        return []
    return value


def duplicate_values(values: List[Any]) -> Set[Any]:
    return {value for value, count in Counter(values).items() if count > 1}


def find_misconfigurations(hosts: List[Dict[str, Any]]) -> Set[str]:
    ids: Set[str] = set()
    for host in hosts:
        for item in host.get("misconfigurations", []):
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                ids.add(item["id"])
    return ids


def validate_document(data: Dict[str, Any]) -> Tuple[ValidationReport, Dict[str, Any]]:
    """Validate cross-references in the network model and return its summary."""
    report = ValidationReport()

    for key in ("metadata", "network", "attacker_scenarios", "goals", "mitigations"):
        if key not in data:
            report.error("root object is missing required field '{}'".format(key))

    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    if "metadata" in data and not metadata:
        report.error("'metadata' must be an object")
    if "network" in data and not network:
        report.error("'network' must be an object")

    zones_raw = get_list(network, "zones", report, "network")
    hosts_raw = get_list(network, "hosts", report, "network")
    firewall_rules = get_list(network, "firewall_rules", report, "network")
    trust_relations = get_list(network, "trust_relations", report, "network")
    data_flows = get_list(network, "data_flows", report, "network")
    scenarios = get_list(data, "attacker_scenarios", report, "root object")
    goals = get_list(data, "goals", report, "root object")
    mitigations = get_list(data, "mitigations", report, "root object")

    zones = [zone for zone in zones_raw if isinstance(zone, dict)]
    hosts = [host for host in hosts_raw if isinstance(host, dict)]
    if len(zones) != len(zones_raw):
        report.error("every network.zones entry must be an object")
    if len(hosts) != len(hosts_raw):
        report.error("every network.hosts entry must be an object")

    zone_ids = [zone.get("id") for zone in zones]
    if any(not isinstance(zone_id, str) or not zone_id for zone_id in zone_ids):
        report.error("every zone must have a non-empty string 'id'")
    for zone_id in sorted(duplicate_values([value for value in zone_ids if isinstance(value, str)])):
        report.error("duplicate zone id '{}'".format(zone_id))
    zone_set = {zone_id for zone_id in zone_ids if isinstance(zone_id, str)}

    host_ids = [host.get("id") for host in hosts]
    if any(not isinstance(host_id, str) or not host_id for host_id in host_ids):
        report.error("every host must have a non-empty string 'id'")
    for host_id in sorted(duplicate_values([value for value in host_ids if isinstance(value, str)])):
        report.error("duplicate host id '{}'".format(host_id))
    host_set = {host_id for host_id in host_ids if isinstance(host_id, str)}
    hosts_by_id = {host["id"]: host for host in hosts if isinstance(host.get("id"), str)}

    declared_host_count = metadata.get("hosts")
    if not isinstance(declared_host_count, int):
        report.error("metadata.hosts must be an integer")
    elif declared_host_count != len(hosts):
        report.error(
            "metadata.hosts declares {}, but {} host records were found".format(
                declared_host_count, len(hosts)
            )
        )

    cve_instances: Set[Tuple[str, str]] = set()
    unique_cves: Set[str] = set()
    for host in hosts:
        host_id = host.get("id", "<unknown host>")
        zone = host.get("zone")
        if zone not in zone_set:
            report.error("host '{}' references unknown zone '{}'".format(host_id, zone))

        services = get_list(host, "services", report, "host '{}'".format(host_id))
        service_names = [service.get("name") for service in services if isinstance(service, dict)]
        if len(service_names) != len(services):
            report.error("every service on host '{}' must be an object".format(host_id))
        for service_name in duplicate_values([name for name in service_names if isinstance(name, str)]):
            report.error("host '{}' has duplicate service '{}'".format(host_id, service_name))
        service_set = {name for name in service_names if isinstance(name, str)}

        for service in services:
            if not isinstance(service, dict):
                continue
            port = service.get("port")
            if not isinstance(port, int) or port < 0 or port > 65535:
                report.error("host '{}' has invalid service port '{}'".format(host_id, port))

        vulnerabilities = get_list(host, "vulnerabilities", report, "host '{}'".format(host_id))
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                report.error("every vulnerability on host '{}' must be an object".format(host_id))
                continue
            cve = vulnerability.get("cve")
            service = vulnerability.get("service")
            if not isinstance(cve, str) or not cve.startswith("CVE-"):
                report.error("host '{}' has invalid CVE identifier '{}'".format(host_id, cve))
                continue
            if service not in service_set:
                report.error(
                    "CVE '{}' on host '{}' references undeclared service '{}'".format(
                        cve, host_id, service
                    )
                )
            cve_instances.add((host_id, cve))
            unique_cves.add(cve)

    def validate_host_or_wildcard(value: Any, field: str, rule_index: int) -> None:
        if value != "*" and value not in host_set:
            report.error("firewall rule #{} references unknown {} '{}'".format(rule_index, field, value))

    for index, rule in enumerate(firewall_rules, start=1):
        if not isinstance(rule, dict):
            report.error("firewall rule #{} must be an object".format(index))
            continue
        for field in ("src_zone", "dst_zone"):
            if rule.get(field) not in zone_set:
                report.error("firewall rule #{} references unknown {} '{}'".format(index, field, rule.get(field)))
        validate_host_or_wildcard(rule.get("src_host"), "src_host", index)
        validate_host_or_wildcard(rule.get("dst_host"), "dst_host", index)
        for field in ("src_host", "dst_host"):
            host_id = rule.get(field)
            zone_field = "src_zone" if field == "src_host" else "dst_zone"
            if host_id in hosts_by_id and hosts_by_id[host_id].get("zone") != rule.get(zone_field):
                report.error(
                    "firewall rule #{}: {} '{}' is not in zone '{}'".format(
                        index, field, host_id, rule.get(zone_field)
                    )
                )
        ports = rule.get("ports")
        if not isinstance(ports, list) or not ports or any(
            not isinstance(port, int) or port < 1 or port > 65535 for port in ports
        ):
            report.error("firewall rule #{} must contain valid TCP/UDP ports".format(index))
        if rule.get("action") not in {"allow", "deny"}:
            report.error("firewall rule #{} has invalid action '{}'".format(index, rule.get("action")))

    trust_ids: Set[str] = set()
    for relation in trust_relations:
        if not isinstance(relation, dict):
            report.error("every trust relation must be an object")
            continue
        trust_id = relation.get("id")
        if not isinstance(trust_id, str) or not trust_id:
            report.error("every trust relation must have a non-empty string 'id'")
        elif trust_id in trust_ids:
            report.error("duplicate trust relation id '{}'".format(trust_id))
        else:
            trust_ids.add(trust_id)
        for field in ("from_host", "to_host"):
            if relation.get(field) not in host_set:
                report.error("trust relation '{}' references unknown {} '{}'".format(trust_id, field, relation.get(field)))
        if relation.get("grants") not in VALID_PRIVILEGES:
            report.error("trust relation '{}' has invalid granted privilege '{}'".format(trust_id, relation.get("grants")))

    external_entities = {"ext-customer", "ext-partner", "ext-employee"}
    for flow in data_flows:
        if not isinstance(flow, dict):
            report.error("every data flow must be an object")
            continue
        flow_id = flow.get("id", "<unknown flow>")
        src, dst = flow.get("src"), flow.get("dst")
        for endpoint, value in (("src", src), ("dst", dst)):
            if value not in host_set and value not in external_entities:
                report.error("data flow '{}' references unknown {} '{}'".format(flow_id, endpoint, value))
        protocol = flow.get("protocol")
        expected_services = (
            PROTOCOL_SERVICE_NAMES.get(protocol.upper())
            if isinstance(protocol, str)
            else None
        )
        if expected_services is None:
            report.warning("data flow '{}' uses unsupported protocol '{}' for service validation".format(flow_id, protocol))
        elif dst in hosts_by_id:
            destination_services = {
                service.get("name", "").lower()
                for service in hosts_by_id[dst].get("services", [])
                if isinstance(service, dict)
            }
            if not expected_services.intersection(destination_services):
                report.warning(
                    "data flow '{}' uses {} to '{}', but that destination has no declared matching service".format(
                        flow_id, protocol, dst
                    )
                )

    for scenario in scenarios:
        if not isinstance(scenario, dict):
            report.error("every attacker scenario must be an object")
            continue
        scenario_id = scenario.get("id", "<unknown scenario>")
        entry_zone = scenario.get("entry_zone")
        entry_host = scenario.get("entry_host")
        if (entry_zone is None) == (entry_host is None):
            report.error("scenario '{}' must define exactly one of entry_zone or entry_host".format(scenario_id))
        if entry_zone is not None and entry_zone not in zone_set:
            report.error("scenario '{}' references unknown entry zone '{}'".format(scenario_id, entry_zone))
        if entry_host is not None and entry_host not in host_set:
            report.error("scenario '{}' references unknown entry host '{}'".format(scenario_id, entry_host))
        if scenario.get("initial_privilege") not in VALID_PRIVILEGES:
            report.error("scenario '{}' has invalid initial privilege '{}'".format(scenario_id, scenario.get("initial_privilege")))

    for goal in goals:
        if not isinstance(goal, dict):
            report.error("every goal must be an object")
            continue
        goal_id = goal.get("id", "<unknown goal>")
        if goal.get("host") not in host_set:
            report.error("goal '{}' references unknown host '{}'".format(goal_id, goal.get("host")))
        if goal.get("privilege") not in VALID_PRIVILEGES:
            report.error("goal '{}' has invalid privilege '{}'".format(goal_id, goal.get("privilege")))

    misconfig_ids = find_misconfigurations(hosts)
    for mitigation in mitigations:
        if not isinstance(mitigation, dict):
            report.error("every mitigation must be an object")
            continue
        mitigation_id = mitigation.get("id", "<unknown mitigation>")
        mitigation_type = mitigation.get("type")
        cost = mitigation.get("cost")
        if not isinstance(cost, (int, float)) or cost < 0:
            report.error("mitigation '{}' has invalid cost '{}'".format(mitigation_id, cost))

        if mitigation_type == "patch":
            for target in mitigation.get("targets", []):
                if not isinstance(target, list) or len(target) != 2:
                    report.error("patch mitigation '{}' has invalid target '{}'".format(mitigation_id, target))
                    continue
                host_id, cve = target
                if (host_id, cve) not in cve_instances:
                    report.error("patch mitigation '{}' targets missing CVE '{}' on host '{}'".format(mitigation_id, cve, host_id))
        elif mitigation_type == "remove_trust":
            for trust_id in mitigation.get("trusts", []):
                if trust_id not in trust_ids:
                    report.error("mitigation '{}' targets unknown trust '{}'".format(mitigation_id, trust_id))
        elif mitigation_type == "fix_misconfig":
            for misconfig_id in mitigation.get("targets", []):
                if misconfig_id not in misconfig_ids:
                    report.error("mitigation '{}' targets unknown misconfiguration '{}'".format(mitigation_id, misconfig_id))
        elif mitigation_type == "block_flow":
            for flow in mitigation.get("flows", []):
                if not isinstance(flow, list) or len(flow) != 3:
                    report.error("block-flow mitigation '{}' has invalid flow '{}'".format(mitigation_id, flow))
                    continue
                src, dst, port = flow
                if src not in host_set and src not in zone_set:
                    report.error("mitigation '{}' references unknown flow source '{}'".format(mitigation_id, src))
                if dst not in host_set and dst not in zone_set:
                    report.error("mitigation '{}' references unknown flow destination '{}'".format(mitigation_id, dst))
                if not isinstance(port, int) or port < 1 or port > 65535:
                    report.error("mitigation '{}' has invalid blocked port '{}'".format(mitigation_id, port))
        elif mitigation_type == "scale_time":
            factor = mitigation.get("factor")
            if not isinstance(factor, (int, float)) or factor <= 0:
                report.error("scale-time mitigation '{}' needs a positive factor".format(mitigation_id))
        elif mitigation_type != "detect_only":
            report.error("mitigation '{}' has unknown type '{}'".format(mitigation_id, mitigation_type))

    declared_total = data.get("total_mitigation_cost")
    actual_total = sum(
        mitigation.get("cost", 0)
        for mitigation in mitigations
        if isinstance(mitigation, dict) and isinstance(mitigation.get("cost"), (int, float))
    )
    if not isinstance(declared_total, (int, float)):
        report.error("total_mitigation_cost must be numeric")
    elif declared_total != actual_total:
        report.error(
            "total_mitigation_cost is {}, but mitigation costs sum to {}".format(
                declared_total, actual_total
            )
        )

    summary = {
        "network_name": metadata.get("name"),
        "network_version": metadata.get("version"),
        "zones": len(zones),
        "hosts": len(hosts),
        "firewall_rules": len(firewall_rules),
        "trust_relations": len(trust_relations),
        "data_flows": len(data_flows),
        "attacker_scenarios": len(scenarios),
        "goals": len(goals),
        "mitigations": len(mitigations),
        "unique_cves": len(unique_cves),
        "cve_instances": len(cve_instances),
        "misconfigurations": len(misconfig_ids),
        "declared_total_mitigation_cost": declared_total,
        "calculated_total_mitigation_cost": actual_total,
    }
    return report, summary


def write_reports(output_dir: Path, report: ValidationReport, summary: Dict[str, Any]) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "validation_report.json").write_text(
        json.dumps(report.as_dict(), indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "network_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a HW3 network JSON model.")
    parser.add_argument("input", type=Path, help="path to network.json")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output/inventory"),
        help="directory for validation_report.json and network_summary.json",
    )
    args = parser.parse_args()

    try:
        data = load_json(args.input)
    except ValueError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    report, summary = validate_document(data)
    write_reports(args.output_dir, report, summary)

    if report.errors:
        print("Validation failed: {} error(s), {} warning(s).".format(len(report.errors), len(report.warnings)))
        for error in report.errors:
            print("ERROR: {}".format(error))
        for warning in report.warnings:
            print("WARNING: {}".format(warning))
        return 1

    print("Validation successful.")
    for key in ("hosts", "zones", "unique_cves", "cve_instances", "mitigations"):
        print("{}: {}".format(key.replace("_", " ").title(), summary[key]))
    print("Warnings: {}".format(len(report.warnings)))
    for warning in report.warnings:
        print("WARNING: {}".format(warning))
    print("Reports written to {}".format(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
