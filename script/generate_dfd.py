#!/usr/bin/env python3
"""Generate the Task 1 Level-1 DFD from the validated system graph.

The DFD keeps declared business data flows distinct from firewall rules.  It
shows hosts as processes, database hosts as data stores, external entities,
zone trust boundaries, exposed services, and directed trust relations.

Usage:
    python3 script/generate_dfd.py network.json

Outputs (by default) are ``output/dfd/dfd_level_1.dot``,
``output/dfd/dfd_level_1.svg``, and ``output/dfd/dfd_level_1.png``.
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Tuple

from loader import load_json, validate_document
from model import build_system_graph


# The order follows the architecture from left to right and top to bottom.
ZONE_ORDER = ("dmz", "corp-lan", "server-lan", "db-zone", "dev-lan", "mgmt")
ZONE_TITLES = {
    "dmz": "DMZ",
    "corp-lan": "Corporate LAN",
    "server-lan": "Server LAN",
    "db-zone": "Database zone",
    "dev-lan": "Development LAN",
    "mgmt": "Management zone",
}
ZONE_LAYOUT = {
    "dmz": (420, 180, 880, 1360),
    "corp-lan": (1450, 180, 880, 1360),
    "server-lan": (2480, 180, 960, 1360),
    "db-zone": (3590, 180, 780, 1360),
    "dev-lan": (1450, 1660, 880, 620),
    "mgmt": (2480, 1660, 960, 620),
}
ZONE_COLORS = {
    "dmz": "#4e79a7",
    "corp-lan": "#59a14f",
    "server-lan": "#f28e2b",
    "db-zone": "#e15759",
    "dev-lan": "#b07aa1",
    "mgmt": "#76b7b2",
}


def is_database_host(attributes: Mapping[str, Any]) -> bool:
    """Classify database hosts as DFD data stores from their declared role."""
    return "database" in (attributes.get("role") or "").lower()


def endpoint_host_id(graph: Any, node_id: str) -> str:
    """Normalize a service endpoint to the process/data-store host that owns it."""
    attributes = graph.nodes[node_id]
    if attributes["node_type"] == "service":
        return "host:{}".format(attributes["host"])
    return node_id


def host_services(graph: Any, host_node: str) -> List[str]:
    """Return deterministic service descriptions shown inside a DFD process."""
    services = []
    for _, service_node, _, attributes in graph.out_edges(host_node, keys=True, data=True):
        if attributes.get("relation") != "exposes":
            continue
        service = graph.nodes[service_node]
        port = service.get("port")
        descriptor = "{}:{}".format(service["name"], port)
        if port == 0:
            descriptor += " (local)"
        services.append(descriptor)
    return sorted(services)


def build_dfd_view(graph: Any) -> Dict[str, Any]:
    """Project the system graph into DFD elements and relations.

    Firewall rules deliberately do not become DFD arrows: they express policy
    and are consumed by reachability analysis.  The solid arrows here are only
    the ten declared business data flows.
    """
    elements: Dict[str, Dict[str, Any]] = {}
    zones: Dict[str, List[str]] = defaultdict(list)

    for node_id, attributes in graph.nodes(data=True):
        node_type = attributes["node_type"]
        if node_type == "host":
            dfd_type = "data_store" if is_database_host(attributes) else "process"
            elements[node_id] = {
                "id": node_id,
                "source_id": attributes["source_id"],
                "type": dfd_type,
                "name": attributes.get("name") or attributes["source_id"],
                "role": attributes.get("role") or "",
                "zone": attributes["zone"],
                "services": host_services(graph, node_id),
            }
            zones[attributes["zone"]].append(node_id)
        elif node_type == "external_entity":
            elements[node_id] = {
                "id": node_id,
                "source_id": attributes["source_id"],
                "type": "external_entity",
                "name": attributes["label"],
                "role": "",
                "zone": None,
                "services": [],
            }

    data_flows = []
    trusts = []
    for source, target, _, attributes in graph.edges(keys=True, data=True):
        relation = attributes.get("relation")
        if relation == "data_flow":
            data_flows.append(
                {
                    "id": attributes["source_id"],
                    "source": endpoint_host_id(graph, source),
                    "target": endpoint_host_id(graph, target),
                    "protocol": attributes.get("protocol", "unknown"),
                    "data": attributes.get("data", "unspecified data"),
                    "resolved_service": attributes["resolved_service"],
                }
            )
        elif relation == "trust":
            trusts.append(
                {
                    "id": attributes["source_id"],
                    "source": source,
                    "target": target,
                    "trust_type": attributes.get("trust_type", "trust"),
                    "grants": attributes.get("grants", "unspecified"),
                    "requires": attributes.get("requires"),
                }
            )

    return {
        "title": "{} — Level-1 Data Flow Diagram".format(graph.graph["name"]),
        "elements": elements,
        "zones": {zone: sorted(nodes) for zone, nodes in zones.items()},
        "data_flows": sorted(data_flows, key=lambda item: item["id"]),
        "trust_relations": sorted(trusts, key=lambda item: item["id"]),
    }


def dot_quote(value: Any) -> str:
    return json.dumps(str(value))


def element_dot_label(element: Mapping[str, Any]) -> str:
    lines = ["{} ({})".format(element["name"], element["source_id"])]
    if element["role"]:
        lines.append(element["role"])
    if element["services"]:
        lines.append("services: {}".format(", ".join(element["services"])))
    return "\n".join(lines)


def write_dot(view: Mapping[str, Any], destination: Path) -> None:
    """Export a portable Graphviz representation with zone clusters."""
    lines = [
        "digraph dfd_level_1 {",
        "  graph [rankdir=LR, splines=polyline, pad=0.35, nodesep=0.55, ranksep=1.2, bgcolor=white, fontname=Helvetica, label={}, labelloc=t, fontsize=24];".format(dot_quote(view["title"])),
        "  node [fontname=Helvetica, fontsize=10, margin=0.14];",
        "  edge [fontname=Helvetica, fontsize=9];",
    ]

    external_ids = sorted(
        element_id
        for element_id, element in view["elements"].items()
        if element["type"] == "external_entity"
    )
    for element_id in external_ids:
        element = view["elements"][element_id]
        lines.append(
            "  {} [label={}, shape=box, style=filled, fillcolor=\"#d9edf7\", color=\"#31708f\"];".format(
                dot_quote(element_id), dot_quote(element_dot_label(element))
            )
        )

    for zone in ZONE_ORDER:
        members = view["zones"].get(zone, [])
        if not members:
            continue
        lines.extend(
            [
                "  subgraph cluster_{} {{".format(zone.replace("-", "_")),
                "    label={}; color={}; style=\"rounded,dashed\"; penwidth=1.4; fontsize=16; fontname=Helvetica;".format(
                    dot_quote(ZONE_TITLES.get(zone, zone)), dot_quote(ZONE_COLORS.get(zone, "#666666"))
                ),
            ]
        )
        for element_id in members:
            element = view["elements"][element_id]
            if element["type"] == "data_store":
                shape, fill = "cylinder", "#fff2cc"
            else:
                shape, fill = "box, style=\"rounded,filled\"", "#e2f0d9"
            if element["type"] == "data_store":
                lines.append(
                    "    {} [label={}, shape={}, style=filled, fillcolor={}, color=\"#a66f00\"];".format(
                        dot_quote(element_id), dot_quote(element_dot_label(element)), shape, dot_quote(fill)
                    )
                )
            else:
                lines.append(
                    "    {} [label={}, shape={}, fillcolor={}, color=\"#548235\"];".format(
                        dot_quote(element_id), dot_quote(element_dot_label(element)), shape, dot_quote(fill)
                    )
                )
        lines.append("  }")

    for flow in view["data_flows"]:
        label = "{}: {} — {}".format(flow["id"], flow["protocol"], flow["data"])
        lines.append(
            "  {} -> {} [label={}, color=\"#1f5a96\", fontcolor=\"#1f5a96\", penwidth=1.8];".format(
                dot_quote(flow["source"]), dot_quote(flow["target"]), dot_quote(label)
            )
        )
    for trust in view["trust_relations"]:
        label = "{}: {} → {}".format(trust["id"], trust["trust_type"], trust["grants"])
        lines.append(
            "  {} -> {} [label={}, color=\"#8e44ad\", fontcolor=\"#8e44ad\", style=dashed, penwidth=1.2, constraint=false];".format(
                dot_quote(trust["source"]), dot_quote(trust["target"]), dot_quote(label)
            )
        )

    lines.append("}")
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")


def wrap_text(text: str, maximum: int = 28) -> List[str]:
    words = text.split()
    lines: List[str] = []
    current = ""
    for word in words:
        candidate = word if not current else "{} {}".format(current, word)
        if current and len(candidate) > maximum:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines or [""]


def svg_text(x: float, y: float, lines: Iterable[str], size: int = 18, weight: str = "normal") -> str:
    """Render centred multi-line text without relying on SVG ``tspan`` support.

    ``sips`` rasterizes separate text nodes consistently, whereas its handling
    of a sequence of ``tspan`` elements varies across macOS releases.
    """
    escaped = [html.escape(line) for line in lines]
    line_height = size + 4
    start_y = y - ((len(escaped) - 1) * line_height / 2)
    text_nodes = [
        '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-family="Arial, Helvetica, sans-serif" font-size="{}" font-weight="{}">{}</text>'.format(
            x, start_y + index * line_height, size, weight, line
        )
        for index, line in enumerate(escaped)
    ]
    return "<g>{}</g>".format("".join(text_nodes))


def zone_member_positions(view: Mapping[str, Any]) -> Tuple[Dict[str, Tuple[float, float]], Dict[str, Tuple[int, int]]]:
    """Lay out the fixed scenario architecture while deriving all nodes from input."""
    positions: Dict[str, Tuple[float, float]] = {}
    dimensions: Dict[str, Tuple[int, int]] = {}
    for zone in ZONE_ORDER:
        members = view["zones"].get(zone, [])
        if not members:
            continue
        x, y, width, height = ZONE_LAYOUT[zone]
        columns = 1 if zone == "db-zone" else (3 if len(members) >= 7 else 2)
        rows = max(1, (len(members) + columns - 1) // columns)
        cell_width = (width - 80) / columns
        cell_height = (height - 110) / rows
        for index, member in enumerate(members):
            col, row = index % columns, index // columns
            positions[member] = (x + 40 + cell_width * (col + 0.5), y + 75 + cell_height * (row + 0.5))
            element = view["elements"][member]
            dimensions[member] = (250 if element["type"] == "data_store" else 230, 125 if element["type"] == "data_store" else 110)

    external_targets = {flow["source"]: flow["target"] for flow in view["data_flows"] if flow["source"].startswith("external:")}
    external_ids = sorted(element_id for element_id, item in view["elements"].items() if item["type"] == "external_entity")
    fallback_y = 380
    for external_id in external_ids:
        target = external_targets.get(external_id)
        target_y = positions.get(target, (0, fallback_y))[1]
        # An external actor connecting to a process in the second DMZ column
        # would otherwise have its direct line pass through the first-column
        # process. Offset it vertically so the visual path is unambiguous.
        if target and target.startswith("host:"):
            target_x = positions[target][0]
            dmz_left_column_x = positions.get("host:H01", (target_x, 0))[0]
            if target_x > dmz_left_column_x:
                target_y -= 115
        positions[external_id] = (190, target_y)
        dimensions[external_id] = (260, 90)
        fallback_y += 250
    return positions, dimensions


def edge_endpoints(
    source: Tuple[float, float], target: Tuple[float, float], source_size: Tuple[int, int], target_size: Tuple[int, int]
) -> Tuple[Tuple[float, float], Tuple[float, float]]:
    """Clip a centre-to-centre connector at the bounding boxes of its endpoints."""
    dx, dy = target[0] - source[0], target[1] - source[1]
    if dx == 0 and dy == 0:
        return source, target

    def clipped(point: Tuple[float, float], size: Tuple[int, int], sign: float) -> Tuple[float, float]:
        half_width, half_height = size[0] / 2 + 4, size[1] / 2 + 4
        candidates = []
        if dx:
            candidates.append(half_width / abs(dx))
        if dy:
            candidates.append(half_height / abs(dy))
        scale = min(candidates)
        return point[0] + sign * dx * scale, point[1] + sign * dy * scale

    return clipped(source, source_size, 1), clipped(target, target_size, -1)


def svg_arrowhead(start: Tuple[float, float], end: Tuple[float, float], color: str) -> str:
    """Draw an explicit triangular arrowhead compatible with SVG rasterizers.

    macOS ``sips`` omits SVG ``marker-end`` elements on some releases.  A
    polygon is ordinary SVG geometry, so the direction remains visible in the
    PNG as well as in the SVG source.
    """
    delta_x, delta_y = end[0] - start[0], end[1] - start[1]
    length = (delta_x ** 2 + delta_y ** 2) ** 0.5
    if length == 0:
        return ""
    unit_x, unit_y = delta_x / length, delta_y / length
    base_x, base_y = end[0] - unit_x * 15, end[1] - unit_y * 15
    perpendicular_x, perpendicular_y = -unit_y * 6, unit_x * 6
    return '<polygon points="{:.1f},{:.1f} {:.1f},{:.1f} {:.1f},{:.1f}" fill="{}"/>'.format(
        end[0], end[1],
        base_x + perpendicular_x, base_y + perpendicular_y,
        base_x - perpendicular_x, base_y - perpendicular_y,
        color,
    )


def svg_edge(source: Tuple[float, float], target: Tuple[float, float], source_size: Tuple[int, int], target_size: Tuple[int, int], label: str, color: str, dashed: bool = False) -> str:
    start, end = edge_endpoints(source, target, source_size, target_size)
    dash = ' stroke-dasharray="9,7"' if dashed else ""
    mid_x, mid_y = (start[0] + end[0]) / 2, (start[1] + end[1]) / 2
    label_lines = wrap_text(label, 30)
    label_width = max(110, max(len(line) for line in label_lines) * 10 + 18)
    label_height = len(label_lines) * 21 + 12
    return (
        '<line x1="{:.1f}" y1="{:.1f}" x2="{:.1f}" y2="{:.1f}" stroke="{}" stroke-width="3"{}/>{}'
        '<rect x="{:.1f}" y="{:.1f}" width="{}" height="{}" rx="4" fill="white" fill-opacity="0.92" stroke="{}" stroke-opacity="0.35"/>{}'
    ).format(
        start[0], start[1], end[0], end[1], color, dash, svg_arrowhead(start, end, color),
        mid_x - label_width / 2, mid_y - label_height / 2, label_width, label_height, color,
        svg_text(mid_x, mid_y, label_lines, size=15),
    )


def svg_process(x: float, y: float, width: int, height: int, element: Mapping[str, Any]) -> str:
    lines = ["{} ({})".format(element["name"], element["source_id"])]
    lines.extend(wrap_text(element["role"], 27)[:2])
    if element["services"]:
        lines.extend(wrap_text("services: {}".format(", ".join(element["services"])), 29)[:2])
    return (
        '<rect x="{:.1f}" y="{:.1f}" width="{}" height="{}" rx="15" fill="#e2f0d9" stroke="#548235" stroke-width="2"/>{}'
    ).format(x - width / 2, y - height / 2, width, height, svg_text(x, y, lines, size=16, weight="normal"))


def svg_data_store(x: float, y: float, width: int, height: int, element: Mapping[str, Any]) -> str:
    left, top = x - width / 2, y - height / 2
    ellipse_height = 28
    lines = ["{} ({})".format(element["name"], element["source_id"])]
    lines.extend(wrap_text(element["role"], 27)[:2])
    if element["services"]:
        lines.extend(wrap_text("services: {}".format(", ".join(element["services"])), 29)[:2])
    return (
        '<path d="M {l:.1f} {cy:.1f} a {rx:.1f} {ry} 0 0 1 {w} 0 v {body} a {rx:.1f} {ry} 0 0 1 -{w} 0 z" fill="#fff2cc" stroke="#a66f00" stroke-width="2"/>'
        '<ellipse cx="{x:.1f}" cy="{top:.1f}" rx="{rx:.1f}" ry="{ry}" fill="#fff2cc" stroke="#a66f00" stroke-width="2"/>{text}'
    ).format(l=left, cy=top + ellipse_height / 2, rx=width / 2, ry=ellipse_height / 2, w=width, body=height - ellipse_height, x=x, top=top + ellipse_height / 2, text=svg_text(x, y + 8, lines, size=16))


def write_svg(view: Mapping[str, Any], destination: Path) -> None:
    """Create a self-contained SVG; macOS ``sips`` rasterizes it to PNG."""
    positions, dimensions = zone_member_positions(view)
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="4500" height="2500" viewBox="0 0 4500 2500">',
        '<rect width="4500" height="2500" fill="white"/>',
        svg_text(2250, 65, [view["title"]], size=34, weight="bold"),
    ]

    for zone in ZONE_ORDER:
        if zone not in view["zones"]:
            continue
        x, y, width, height = ZONE_LAYOUT[zone]
        color = ZONE_COLORS[zone]
        parts.append('<rect x="{}" y="{}" width="{}" height="{}" rx="18" fill="none" stroke="{}" stroke-width="3" stroke-dasharray="11,8"/>'.format(x, y, width, height, color))
        parts.append(svg_text(x + width / 2, y + 30, [ZONE_TITLES[zone] + " trust boundary"], size=21, weight="bold"))

    for flow in view["data_flows"]:
        label = "{}: {} — {}".format(flow["id"], flow["protocol"], flow["data"])
        parts.append(svg_edge(positions[flow["source"]], positions[flow["target"]], dimensions[flow["source"]], dimensions[flow["target"]], label, "#1f5a96"))
    for trust in view["trust_relations"]:
        label = "{}: {} ({})".format(trust["id"], trust["trust_type"], trust["grants"])
        parts.append(svg_edge(positions[trust["source"]], positions[trust["target"]], dimensions[trust["source"]], dimensions[trust["target"]], label, "#8e44ad", dashed=True))

    for element_id, element in sorted(view["elements"].items()):
        x, y = positions[element_id]
        width, height = dimensions[element_id]
        if element["type"] == "external_entity":
            parts.append('<rect x="{:.1f}" y="{:.1f}" width="{}" height="{}" fill="#d9edf7" stroke="#31708f" stroke-width="2"/>{}'.format(x - width / 2, y - height / 2, width, height, svg_text(x, y, wrap_text(element["name"], 24), size=18)))
        elif element["type"] == "data_store":
            parts.append(svg_data_store(x, y, width, height, element))
        else:
            parts.append(svg_process(x, y, width, height, element))

    legend_x, legend_y = 160, 2380
    parts.extend(
        [
            '<rect x="{}" y="{}" width="4180" height="92" rx="12" fill="#fafafa" stroke="#999999"/>'.format(legend_x, legend_y),
            '<rect x="210" y="2412" width="95" height="38" rx="8" fill="#e2f0d9" stroke="#548235" stroke-width="2"/>',
            svg_text(380, 2431, ["process / host; listed services are exposed inventory services"], size=16),
            '<ellipse cx="1540" cy="2431" rx="58" ry="20" fill="#fff2cc" stroke="#a66f00" stroke-width="2"/>',
            svg_text(1725, 2431, ["data store / database host"], size=16),
            '<line x1="2270" y1="2431" x2="2390" y2="2431" stroke="#1f5a96" stroke-width="3"/>' + svg_arrowhead((2270, 2431), (2390, 2431), "#1f5a96"),
            svg_text(2580, 2431, ["declared business data flow"], size=16),
            '<line x1="3120" y1="2431" x2="3240" y2="2431" stroke="#8e44ad" stroke-width="3" stroke-dasharray="9,7"/>' + svg_arrowhead((3120, 2431), (3240, 2431), "#8e44ad"),
            svg_text(3635, 2431, ["directed trust relation (not a firewall rule)"], size=16),
        ]
    )
    parts.append("</svg>")
    destination.write_text("\n".join(parts) + "\n", encoding="utf-8")


def render_png(svg_path: Path, png_path: Path) -> None:
    """Rasterize the generated SVG using the macOS system image converter."""
    sips = shutil.which("sips")
    if sips is None:
        raise RuntimeError("PNG rendering requires macOS 'sips'; the SVG and DOT were still generated.")
    result = subprocess.run(
        [sips, "-s", "format", "png", str(svg_path), "--out", str(png_path)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("sips could not render '{}': {}".format(svg_path, result.stderr.strip() or result.stdout.strip()))


def generate(input_path: Path, output_dir: Path) -> Dict[str, Any]:
    """Validate input, build the graph, and export the automated Level-1 DFD."""
    data = load_json(input_path)
    report, _ = validate_document(data)
    if not report.valid:
        raise ValueError("input validation failed: {}".format("; ".join(report.errors)))

    view = build_dfd_view(build_system_graph(data))
    output_dir.mkdir(parents=True, exist_ok=True)
    dot_path = output_dir / "dfd_level_1.dot"
    svg_path = output_dir / "dfd_level_1.svg"
    png_path = output_dir / "dfd_level_1.png"
    write_dot(view, dot_path)
    write_svg(view, svg_path)
    render_png(svg_path, png_path)
    return view


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the automated Task 1 Level-1 DFD.")
    parser.add_argument("input", type=Path, help="path to a network JSON model")
    parser.add_argument("--output-dir", type=Path, default=Path("output/dfd"), help="directory for Level-1 DFD exports")
    args = parser.parse_args()

    try:
        view = generate(args.input, args.output_dir)
    except (ValueError, RuntimeError) as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    print("Level-1 DFD generated successfully.")
    print("Elements: {} ({} processes, {} data stores, {} external entities)".format(
        len(view["elements"]),
        sum(item["type"] == "process" for item in view["elements"].values()),
        sum(item["type"] == "data_store" for item in view["elements"].values()),
        sum(item["type"] == "external_entity" for item in view["elements"].values()),
    ))
    print("Business data flows: {}".format(len(view["data_flows"])))
    print("Trust relations: {}".format(len(view["trust_relations"])))
    print("DFD exports written to {}".format(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
