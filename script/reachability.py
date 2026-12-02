#!/usr/bin/env python3
"""Build ACL and service-aware reachability matrices for Task 1.

The matrix is directional.  Rows are connection initiators and columns are
connection targets.  ``internet`` is a pseudo-endpoint that retains both
Internet ingress and egress firewall policy even though it is not an
inventoried host.

Usage:
    python3 script/reachability.py network.json

The output distinguishes:
* ACL reachability: a firewall rule or intra-zone assumption permits a port;
* service reachability: that permitted port is actually exposed by the target.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set, Tuple

from loader import PROTOCOL_SERVICE_NAMES, load_json, validate_document

INTERNET_ENDPOINT = "internet"


def endpoint_records(data: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Create host endpoints plus the pseudo-endpoint used for Internet policy."""
    records = {
        INTERNET_ENDPOINT: {
            "id": INTERNET_ENDPOINT,
            "name": "Internet (pseudo-endpoint)",
            "zone": "internet",
            "kind": "external_network",
            "services": [],
        }
    }
    for host in data["network"]["hosts"]:
        records[host["id"]] = {
            "id": host["id"],
            "name": host["name"],
            "zone": host["zone"],
            "kind": "host",
            "services": [service for service in host["services"] if service["port"] != 0],
        }
    return records


def rule_matches_endpoint(rule_host: str, endpoint: Mapping[str, Any]) -> bool:
    """Match a rule host selector to an internal host or the Internet wildcard."""
    if endpoint["kind"] == "external_network":
        return rule_host == "*"
    return rule_host in {"*", endpoint["id"]}


def matching_firewall_ports(
    source: Mapping[str, Any],
    destination: Mapping[str, Any],
    rules: Sequence[Mapping[str, Any]],
) -> Tuple[Set[int], List[int], List[int]]:
    """Return permitted ports and matching allow/deny rules for one direction.

    The input has no rule-order or priority field.  Therefore, should a future
    input contain both actions for the same tuple, this fail-closed model gives
    a matching ``deny`` precedence over a matching ``allow`` for that port.
    The supplied input only contains allow rules, so this does not alter its
    current result.
    """
    allowed: Set[int] = set()
    denied: Set[int] = set()
    allow_rules: List[int] = []
    deny_rules: List[int] = []
    for index, rule in enumerate(rules, start=1):
        if rule["src_zone"] != source["zone"] or rule["dst_zone"] != destination["zone"]:
            continue
        if not rule_matches_endpoint(rule["src_host"], source):
            continue
        if not rule_matches_endpoint(rule["dst_host"], destination):
            continue
        ports = set(rule["ports"])
        if rule["action"] == "allow":
            allowed.update(ports)
            allow_rules.append(index)
        else:
            denied.update(ports)
            deny_rules.append(index)
    return allowed - denied, allow_rules, deny_rules


def cell_for_pair(
    source: Mapping[str, Any], destination: Mapping[str, Any], rules: Sequence[Mapping[str, Any]]
) -> Dict[str, Any]:
    """Compute one directional matrix cell under the documented assumptions."""
    if source["id"] == destination["id"]:
        return {
            "acl_ports": [],
            "services": [],
            "basis": "same_endpoint",
            "matching_allow_rules": [],
            "matching_deny_rules": [],
        }

    if source["kind"] == "host" and destination["kind"] == "host" and source["zone"] == destination["zone"]:
        # A3: absent internal ACLs, every peer can initiate to each declared
        # network-exposed service in its own zone.
        acl_ports = {service["port"] for service in destination["services"]}
        allow_rules: List[int] = []
        deny_rules: List[int] = []
        basis = "intra_zone_assumption"
    else:
        acl_ports, allow_rules, deny_rules = matching_firewall_ports(source, destination, rules)
        basis = "firewall_rule" if acl_ports else "default_deny"

    services = [
        {
            "name": service["name"],
            "product": service.get("product"),
            "version": service.get("version"),
            "port": service["port"],
        }
        for service in destination["services"]
        if service["port"] in acl_ports
    ]
    return {
        "acl_ports": sorted(acl_ports),
        "services": sorted(services, key=lambda item: (item["port"], item["name"])),
        "basis": basis,
        "matching_allow_rules": allow_rules,
        "matching_deny_rules": deny_rules,
    }


def build_reachability(data: Mapping[str, Any]) -> Dict[str, Any]:
    """Build detailed ACL and service-aware reachability for every endpoint pair."""
    endpoints = endpoint_records(data)
    endpoint_ids = [INTERNET_ENDPOINT] + sorted(host_id for host_id in endpoints if host_id != INTERNET_ENDPOINT)
    rules = data["network"]["firewall_rules"]
    matrix: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for source_id in endpoint_ids:
        matrix[source_id] = {}
        for destination_id in endpoint_ids:
            matrix[source_id][destination_id] = cell_for_pair(
                endpoints[source_id], endpoints[destination_id], rules
            )

    flow_checks = validate_declared_data_flows(data, endpoints, matrix)
    acl_cells = [
        cell
        for source_id in endpoint_ids
        for destination_id, cell in matrix[source_id].items()
        if source_id != destination_id and cell["acl_ports"]
    ]
    service_edges = [
        service
        for source_id in endpoint_ids
        for destination_id, cell in matrix[source_id].items()
        if source_id != destination_id
        for service in cell["services"]
    ]
    return {
        "model": {
            "type": "directed_service_aware_reachability",
            "internet_pseudo_endpoint": INTERNET_ENDPOINT,
            "default_inter_zone_policy": "deny",
            "intra_zone_policy": "all declared non-local destination services reachable",
            "stateful_return_traffic": "not represented as a reverse initiation edge",
            "firewall_conflict_policy": "deny overrides allow when both match the same port",
        },
        "endpoints": [endpoints[endpoint_id] for endpoint_id in endpoint_ids],
        "matrix": matrix,
        "summary": {
            "endpoint_count": len(endpoint_ids),
            "internal_host_count": len(endpoint_ids) - 1,
            "acl_reachable_direction_count": len(acl_cells),
            "service_reachable_edge_count": len(service_edges),
            "declared_data_flow_count": len(flow_checks),
            "declared_data_flows_service_reachable": sum(check["service_reachable"] for check in flow_checks),
            "declared_data_flows_acl_only": sum(check["acl_reachable"] and not check["service_reachable"] for check in flow_checks),
        },
        "declared_data_flow_checks": flow_checks,
    }


def data_flow_source_endpoint(flow_source: str, endpoints: Mapping[str, Mapping[str, Any]]) -> str:
    """Map legitimate external DFD entities to the Internet policy source."""
    return flow_source if flow_source in endpoints else INTERNET_ENDPOINT


def validate_declared_data_flows(
    data: Mapping[str, Any],
    endpoints: Mapping[str, Mapping[str, Any]],
    matrix: Mapping[str, Mapping[str, Mapping[str, Any]]],
) -> List[Dict[str, Any]]:
    """State whether each business flow is permitted and service-realizable."""
    checks: List[Dict[str, Any]] = []
    for flow in data["network"]["data_flows"]:
        source_id = data_flow_source_endpoint(flow["src"], endpoints)
        destination_id = flow["dst"]
        cell = matrix[source_id][destination_id]
        expected_service_names = PROTOCOL_SERVICE_NAMES.get(flow["protocol"].upper(), set())
        protocol_services = [
            service for service in cell["services"] if service["name"].lower() in expected_service_names
        ]
        checks.append(
            {
                "id": flow["id"],
                "declared_source": flow["src"],
                "matrix_source": source_id,
                "destination": destination_id,
                "protocol": flow["protocol"],
                "data": flow["data"],
                "acl_reachable": bool(cell["acl_ports"]),
                "service_reachable": bool(protocol_services),
                "reachable_services": protocol_services,
                "note": (
                    "declared flow is allowed but its destination lacks a matching exposed service"
                    if cell["acl_ports"] and not protocol_services
                    else None
                ),
            }
        )
    return checks


def matrix_cell_label(cell: Mapping[str, Any], service_aware: bool) -> str:
    """Format a concise cell for a human-readable CSV matrix."""
    if service_aware:
        return "; ".join("{}:{}".format(item["name"], item["port"]) for item in cell["services"]) or "-"
    return "; ".join(str(port) for port in cell["acl_ports"]) or "-"


def write_matrix_csv(
    path: Path,
    endpoint_ids: Sequence[str],
    matrix: Mapping[str, Mapping[str, Mapping[str, Any]]],
    service_aware: bool,
) -> None:
    """Write a standard rows-by-columns matrix for direct inspection."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["source \\ destination", *endpoint_ids])
        for source_id in endpoint_ids:
            writer.writerow(
                [source_id, *[matrix_cell_label(matrix[source_id][destination_id], service_aware) for destination_id in endpoint_ids]]
            )


def write_acl_detail_csv(
    path: Path,
    endpoint_ids: Sequence[str],
    endpoints: Mapping[str, Mapping[str, Any]],
    matrix: Mapping[str, Mapping[str, Mapping[str, Any]]],
) -> None:
    """Write every permitted ACL tuple, including allowed ports without services."""
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=(
                "source",
                "source_zone",
                "destination",
                "destination_zone",
                "permitted_port",
                "basis",
                "matching_allow_rules",
                "matching_deny_rules",
                "destination_service",
            ),
            lineterminator="\n",
        )
        writer.writeheader()
        for source_id in endpoint_ids:
            for destination_id in endpoint_ids:
                cell = matrix[source_id][destination_id]
                services_by_port = {}
                for service in cell["services"]:
                    services_by_port.setdefault(service["port"], []).append(service["name"])
                for port in cell["acl_ports"]:
                    writer.writerow(
                        {
                            "source": source_id,
                            "source_zone": endpoints[source_id]["zone"],
                            "destination": destination_id,
                            "destination_zone": endpoints[destination_id]["zone"],
                            "permitted_port": port,
                            "basis": cell["basis"],
                            "matching_allow_rules": ";".join(map(str, cell["matching_allow_rules"])),
                            "matching_deny_rules": ";".join(map(str, cell["matching_deny_rules"])),
                            "destination_service": ";".join(sorted(services_by_port.get(port, []))),
                        }
                    )


def export_reachability(result: Mapping[str, Any], output_dir: Path) -> None:
    """Export machine-readable detail plus two conventional CSV matrices."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "reachability_matrix.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "reachability_summary.json").write_text(
        json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "declared_data_flow_checks.json").write_text(
        json.dumps(result["declared_data_flow_checks"], indent=2) + "\n", encoding="utf-8"
    )
    endpoint_ids = [endpoint["id"] for endpoint in result["endpoints"]]
    endpoints = {endpoint["id"]: endpoint for endpoint in result["endpoints"]}
    write_matrix_csv(
        output_dir / "reachability_acl_matrix.csv", endpoint_ids, result["matrix"], service_aware=False
    )
    write_matrix_csv(
        output_dir / "reachability_service_matrix.csv", endpoint_ids, result["matrix"], service_aware=True
    )
    write_acl_detail_csv(
        output_dir / "reachability_acl_detail.csv", endpoint_ids, endpoints, result["matrix"]
    )


def generate(input_path: Path, output_dir: Path) -> Dict[str, Any]:
    """Validate an input network and export its reachability artifacts."""
    data = load_json(input_path)
    report, _ = validate_document(data)
    if not report.valid:
        raise ValueError("input validation failed: {}".format("; ".join(report.errors)))
    result = build_reachability(data)
    export_reachability(result, output_dir)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ACL and service-aware reachability matrices.")
    parser.add_argument("input", type=Path, help="path to a network JSON model")
    parser.add_argument(
        "--output-dir", type=Path, default=Path("output/reachability"), help="directory for reachability exports"
    )
    args = parser.parse_args()

    try:
        result = generate(args.input, args.output_dir)
    except ValueError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    summary = result["summary"]
    print("Reachability matrices generated successfully.")
    print("Endpoints: {} ({} internal hosts + Internet pseudo-endpoint)".format(summary["endpoint_count"], summary["internal_host_count"]))
    print("ACL-reachable directions: {}".format(summary["acl_reachable_direction_count"]))
    print("Service-reachable edges: {}".format(summary["service_reachable_edge_count"]))
    print("Declared flows service-reachable: {}/{}".format(summary["declared_data_flows_service_reachable"], summary["declared_data_flow_count"]))
    print("Declared flows ACL-only: {}".format(summary["declared_data_flows_acl_only"]))
    print("Reachability exports written to {}".format(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
