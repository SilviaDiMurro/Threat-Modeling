#!/usr/bin/env python3
"""Build the Task 1 system graph from a validated network model.

Usage:
    python3 script/model.py network.json

The output is a JSON export of a NetworkX MultiDiGraph. It models system
components and their declared relationships; it is not an attack graph.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

import networkx as nx

from loader import PROTOCOL_SERVICE_NAMES, load_json, validate_document


EXTERNAL_ENTITY_LABELS = {
    "ext-customer": "External customer",
    "ext-partner": "External partner",
    "ext-employee": "Remote employee",
}


def zone_node_id(zone_id: str) -> str:
    return "zone:{}".format(zone_id)


def host_node_id(host_id: str) -> str:
    return "host:{}".format(host_id)


def service_node_id(host_id: str, service_name: str) -> str:
    return "service:{}:{}".format(host_id, service_name)


def asset_node_id(host_id: str, asset_name: str) -> str:
    return "asset:{}:{}".format(host_id, asset_name)


def external_node_id(entity_id: str) -> str:
    return "external:{}".format(entity_id)


def service_for_protocol(host: Dict[str, Any], protocol: Any) -> Optional[Dict[str, Any]]:
    """Return the destination service matching a declared data-flow protocol."""
    if not isinstance(protocol, str):
        return None
    expected_names = PROTOCOL_SERVICE_NAMES.get(protocol.upper(), set())
    for service in host.get("services", []):
        if isinstance(service, dict) and service.get("name", "").lower() in expected_names:
            return service
    return None


def endpoint_node_id(endpoint: str, hosts_by_id: Dict[str, Dict[str, Any]]) -> str:
    """Return a host node ID when known, otherwise an external entity node ID."""
    if endpoint in hosts_by_id:
        return host_node_id(endpoint)
    return external_node_id(endpoint)


def build_system_graph(data: Dict[str, Any]) -> nx.MultiDiGraph:
    """Create a typed directed multigraph from a validated network document."""
    network = data["network"]
    graph = nx.MultiDiGraph(
        name=data["metadata"].get("name", "Unnamed network"),
        model_type="system_graph",
        network_version=data["metadata"].get("version"),
        cvss_version=data["metadata"].get("cvss_version"),
        firewall_rule_count=len(network["firewall_rules"]),
    )

    hosts = network["hosts"]
    hosts_by_id = {host["id"]: host for host in hosts}

    # Structural nodes: zones, hosts, services, and stored data assets.
    for zone in network["zones"]:
        graph.add_node(
            zone_node_id(zone["id"]),
            node_type="zone",
            source_id=zone["id"],
            label=zone["id"],
            trusted=zone.get("trusted"),
        )

    for host in hosts:
        host_id = host["id"]
        host_node = host_node_id(host_id)
        graph.add_node(
            host_node,
            node_type="host",
            source_id=host_id,
            label="{} ({})".format(host.get("name", host_id), host_id),
            name=host.get("name"),
            zone=host.get("zone"),
            os=host.get("os"),
            role=host.get("role"),
            criticality=host.get("criticality"),
            vulnerability_count=len(host.get("vulnerabilities", [])),
        )
        graph.add_edge(
            zone_node_id(host["zone"]),
            host_node,
            relation="contains",
        )

        for service in host.get("services", []):
            service_name = service["name"]
            service_node = service_node_id(host_id, service_name)
            graph.add_node(
                service_node,
                node_type="service",
                source_id="{}:{}".format(host_id, service_name),
                label="{}:{}".format(host_id, service_name),
                host=host_id,
                name=service_name,
                product=service.get("product"),
                version=service.get("version"),
                port=service.get("port"),
                network_exposed=service.get("port") != 0,
            )
            graph.add_edge(
                host_node,
                service_node,
                relation="exposes",
                port=service.get("port"),
            )

        for asset_name in host.get("data_assets", []):
            asset_node = asset_node_id(host_id, asset_name)
            graph.add_node(
                asset_node,
                node_type="data_asset",
                source_id="{}:{}".format(host_id, asset_name),
                label=asset_name,
                host=host_id,
                name=asset_name,
            )
            graph.add_edge(host_node, asset_node, relation="stores")

    # External DFD entities are inferred from the endpoints of declared data flows.
    external_ids = {
        endpoint
        for flow in network["data_flows"]
        for endpoint in (flow["src"], flow["dst"])
        if endpoint not in hosts_by_id
    }
    for entity_id in sorted(external_ids):
        graph.add_node(
            external_node_id(entity_id),
            node_type="external_entity",
            source_id=entity_id,
            label=EXTERNAL_ENTITY_LABELS.get(entity_id, entity_id.replace("-", " ").title()),
        )

    # Declared business data flows end at the matching destination service when
    # it is in the inventory. Unresolved flows remain visible and end at the host.
    for flow in network["data_flows"]:
        src = flow["src"]
        dst = flow["dst"]
        target = endpoint_node_id(dst, hosts_by_id)
        resolved_service = False
        if dst in hosts_by_id:
            service = service_for_protocol(hosts_by_id[dst], flow.get("protocol"))
            if service is not None:
                target = service_node_id(dst, service["name"])
                resolved_service = True

        source_zone = hosts_by_id[src]["zone"] if src in hosts_by_id else "external"
        destination_zone = hosts_by_id[dst]["zone"] if dst in hosts_by_id else "external"
        graph.add_edge(
            endpoint_node_id(src, hosts_by_id),
            target,
            relation="data_flow",
            source_id=flow["id"],
            protocol=flow.get("protocol"),
            data=flow.get("data"),
            resolved_service=resolved_service,
            crosses_trust_boundary=source_zone != destination_zone,
        )

    # Trust relationships represent directed authorization/credential paths.
    for trust in network["trust_relations"]:
        source_host = trust["from_host"]
        destination_host = trust["to_host"]
        graph.add_edge(
            host_node_id(source_host),
            host_node_id(destination_host),
            relation="trust",
            source_id=trust["id"],
            trust_type=trust.get("type"),
            grants=trust.get("grants"),
            requires=trust.get("requires"),
            crosses_trust_boundary=(
                hosts_by_id[source_host]["zone"] != hosts_by_id[destination_host]["zone"]
            ),
        )

    return graph


def graph_summary(graph: nx.MultiDiGraph) -> Dict[str, Any]:
    """Return stable counts that make the model easy to test and report."""
    node_types = Counter(attributes["node_type"] for _, attributes in graph.nodes(data=True))
    relations = Counter(attributes["relation"] for _, _, _, attributes in graph.edges(keys=True, data=True))
    unresolved_flows = [
        attributes["source_id"]
        for _, _, _, attributes in graph.edges(keys=True, data=True)
        if attributes["relation"] == "data_flow" and not attributes["resolved_service"]
    ]
    return {
        "graph_type": graph.graph["model_type"],
        "network_name": graph.graph["name"],
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "node_types": dict(sorted(node_types.items())),
        "edge_relations": dict(sorted(relations.items())),
        "firewall_rules_retained_for_reachability": graph.graph["firewall_rule_count"],
        "unresolved_data_flows": sorted(unresolved_flows),
    }


def export_graph(graph: nx.MultiDiGraph, output_dir: Path) -> None:
    """Write a portable JSON export without relying on NetworkX JSON internals."""
    output_dir.mkdir(parents=True, exist_ok=True)
    nodes = [
        {"id": node_id, **attributes}
        for node_id, attributes in sorted(graph.nodes(data=True), key=lambda item: item[0])
    ]
    edges = [
        {"source": source, "target": target, "key": key, **attributes}
        for source, target, key, attributes in sorted(
            graph.edges(keys=True, data=True),
            key=lambda item: (item[0], item[1], str(item[2])),
        )
    ]
    payload = {
        "graph": dict(graph.graph),
        "nodes": nodes,
        "edges": edges,
    }
    (output_dir / "system_graph.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "system_graph_summary.json").write_text(
        json.dumps(graph_summary(graph), indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the Task 1 system graph.")
    parser.add_argument("input", type=Path, help="path to a network JSON model")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output/inventory"),
        help="directory for system_graph.json and system_graph_summary.json",
    )
    args = parser.parse_args()

    try:
        data = load_json(args.input)
    except ValueError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    report, _ = validate_document(data)
    if not report.valid:
        print("ERROR: graph was not built because input validation failed.", file=sys.stderr)
        for error in report.errors:
            print("ERROR: {}".format(error), file=sys.stderr)
        return 1

    graph = build_system_graph(data)
    export_graph(graph, args.output_dir)
    summary = graph_summary(graph)
    print("System graph built successfully.")
    print("Nodes: {}".format(summary["nodes"]))
    print("Edges: {}".format(summary["edges"]))
    print("Unresolved data flows: {}".format(", ".join(summary["unresolved_data_flows"]) or "none"))
    print("Graph exports written to {}".format(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
