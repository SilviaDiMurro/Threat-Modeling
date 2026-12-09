

from __future__ import annotations

import csv
import itertools
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import networkx as nx

CVE_CVSS_V31: Dict[str, Tuple[str, str, str, str, str, str, str]] = {
    "CVE-2021-41773": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2021-26855": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2019-11510": ("N", "L", "N", "N", "H", "N", "N"),
    "CVE-2011-2523": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2017-0144": ("N", "H", "N", "N", "H", "H", "H"),
    "CVE-2019-0708": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2021-4034": ("L", "L", "L", "N", "H", "H", "H"),
    "CVE-2021-34527": ("N", "L", "L", "N", "H", "H", "H"),
    "CVE-2021-3156": ("L", "L", "L", "N", "H", "H", "H"),
    "CVE-2020-1472": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2017-7494": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2022-26134": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2021-22205": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2017-5638": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2022-0847": ("L", "L", "L", "N", "H", "H", "H"),
    "CVE-2021-44228": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2012-2122": ("N", "H", "N", "N", "L", "L", "L"),
    "CVE-2016-5195": ("L", "L", "L", "N", "H", "H", "H"),
    "CVE-2022-22965": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2018-7600": ("N", "L", "N", "N", "H", "H", "H"),
    "CVE-2018-15473": ("N", "L", "N", "N", "L", "N", "N"),
    "CVE-2021-43798": ("N", "L", "N", "N", "H", "N", "N"),
}

AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHT = {"L": 0.77, "H": 0.44}
PR_WEIGHT = {"N": 0.85, "L": 0.62, "H": 0.27}
UI_WEIGHT = {"N": 0.85, "R": 0.62}
CIA_WEIGHT = {"N": 0.0, "L": 0.22, "H": 0.56}
PRIV_ORDER = {"none": 0, "user": 1, "root": 2}

NO_FOOTHOLD_CVES = {"CVE-2018-15473", "CVE-2021-43798"}


OUTCOME_OVERRIDES = {
    "CVE-2019-11510": "user",  # read VPN material; model only the stolen VPN credential foothold
    "CVE-2011-2523": "root",   # vsftpd backdoor command execution
    "CVE-2017-0144": "root",   # SMB remote code execution as SYSTEM
    "CVE-2019-0708": "root",   # RDP remote code execution as SYSTEM
    "CVE-2021-34527": "root",  # Print Spooler escalation / SYSTEM execution
    "CVE-2020-1472": "root",   # domain-controller compromise
}


def pre_condition(av: str, pr: str) -> Tuple[str, str]:
    """Map CVSS attack vector and privileges required to graph preconditions."""
    return ("REMOTE" if av == "N" else "LOCAL", {"N": "none", "L": "user", "H": "root"}[pr])


def post_condition(c: str, i: str, a: str) -> str:
    """Legacy generic CIA abstraction, retained for unit-level documentation.

    Graph construction uses :func:`vulnerability_outcome` instead, so that
    information disclosure is never confused with code execution.
    """
    if "H" in (c, i, a):
        return "root"
    if "L" in (c, i, a):
        return "user"
    return "none"


def compute_lambda(av: str, ac: str, pr: str, ui: str) -> float:
    """Return a normalized exploit-success rate in the interval (0, 1]."""
    raw = AV_WEIGHT[av] * AC_WEIGHT[ac] * PR_WEIGHT[pr] * UI_WEIGHT[ui]
    return round(min(1.0, raw / 0.4728), 4)


def compute_cia_impact(c: str, i: str, a: str, criticality: int) -> float:
    """Combine CVSS CIA impact with asset criticality on a documented 0--11 scale."""
    isc_base = 1 - ((1 - CIA_WEIGHT[c]) * (1 - CIA_WEIGHT[i]) * (1 - CIA_WEIGHT[a]))
    return round(6.42 * isc_base + criticality, 3)


def service_account_privilege(host: Mapping[str, Any]) -> str:
    """Return the highest account privilege explicitly declared for a host."""
    privileges = [account.get("privilege", "none") for account in host.get("accounts", [])]
    return max(privileges or ["none"], key=PRIV_ORDER.__getitem__)


def vulnerability_outcome(cve: str, host: Mapping[str, Any], access: str) -> str:
    """Return the privilege obtained by a CVE without inventing a foothold.

    Local vulnerabilities in the inventory are privilege escalations.  Remote
    code execution is bounded by the service account unless a documented
    vulnerability-specific override applies.
    """
    if cve in NO_FOOTHOLD_CVES:
        return "none"
    if cve in OUTCOME_OVERRIDES:
        return OUTCOME_OVERRIDES[cve]
    if access == "LOCAL":
        return "root"
    return service_account_privilege(host)


def mitigation_context(data: Mapping[str, Any]) -> Mapping[str, Any]:
    """Read an optional non-destructive Task 5 overlay, if supplied."""
    context = data.get("_mitigation_context", {})
    return context if isinstance(context, Mapping) else {}


def selector_matches(selector: str, host_id: str, hosts: Mapping[str, Mapping[str, Any]]) -> bool:
    """Match a mitigation selector that may name a host, a zone, or Internet."""
    if selector == host_id:
        return True
    if host_id == "internet":
        return selector == "internet"
    return selector == hosts[host_id]["zone"]


def flow_is_blocked(
    source: str, destination: str, port: int, context: Mapping[str, Any], hosts: Mapping[str, Mapping[str, Any]]
) -> bool:
    """Check whether a Task 5 flow overlay blocks a service-reachability tuple."""
    for rule in context.get("blocked_flows", []):
        if (
            rule.get("port") == port
            and selector_matches(rule.get("source", ""), source, hosts)
            and selector_matches(rule.get("destination", ""), destination, hosts)
        ):
            return True
    return False


def build_service_reachability(data: Mapping[str, Any]) -> Set[Tuple[str, str, int]]:
    """Reproduce Task 1 service-aware reachability, then apply Task 5 blocks."""
    hosts = {host["id"]: host for host in data["network"]["hosts"]}
    zone_hosts: Dict[str, List[str]] = {}
    for host in hosts.values():
        zone_hosts.setdefault(host["zone"], []).append(host["id"])

    exposed = {(host["id"], service["port"]) for host in hosts.values() for service in host.get("services", []) if service["port"] > 0}
    reachable: Set[Tuple[str, str, int]] = set()

    for host_ids in zone_hosts.values():
        for source in host_ids:
            for destination in host_ids:
                if source != destination:
                    reachable.update((source, destination, port) for host_id, port in exposed if host_id == destination)

    for rule in data["network"]["firewall_rules"]:
        if rule["action"] != "allow":
            continue
        sources = ["internet"] if rule["src_zone"] == "internet" else (
            [rule["src_host"]] if rule["src_host"] != "*" else zone_hosts.get(rule["src_zone"], [])
        )
        destinations = [rule["dst_host"]] if rule["dst_host"] != "*" else zone_hosts.get(rule["dst_zone"], [])
        for source in sources:
            for destination in destinations:
                if source != destination:
                    reachable.update(
                        (source, destination, port)
                        for port in rule["ports"]
                        if (destination, port) in exposed
                    )

    context = mitigation_context(data)
    return {
        edge for edge in reachable
        if not flow_is_blocked(edge[0], edge[1], edge[2], context, hosts)
    }


def time_multiplier(destination: str, context: Mapping[str, Any], hosts: Mapping[str, Mapping[str, Any]]) -> float:
    """Return the multiplicative mean-time penalty imposed by selected controls."""
    multiplier = 1.0
    for scaling in context.get("time_scaling", []):
        scope = scaling.get("scope", "all-hosts")
        if scope == "all-hosts" or scope == destination or (destination in hosts and scope == hosts[destination]["zone"]):
            multiplier *= float(scaling["factor"])
    return multiplier


def add_transition(
    graph: nx.MultiDiGraph,
    source: Tuple[str, str],
    destination: Tuple[str, str],
    *,
    label: str,
    step_type: str,
    transition_id: str,
    lambda_val: float,
    impact: float,
    port: Optional[int] = None,
    time_factor: float = 1.0,
) -> None:
    """Add one explicitly labelled attack transition to the MultiGraph."""
    graph.add_edge(
        source,
        destination,
        label=label,
        step_type=step_type,
        transition_id=transition_id,
        lambda_val=lambda_val,
        impact=impact,
        port=port,
        time_factor=time_factor,
    )


def build_attack_graph(data: Mapping[str, Any]) -> nx.MultiDiGraph:
    """Build the Task 4 state-based MultiGraph from a validated network model."""
    graph = nx.MultiDiGraph(model="MultiGraph (state-based directed multigraph)")
    hosts = {host["id"]: host for host in data["network"]["hosts"]}
    reachable = build_service_reachability(data)
    context = mitigation_context(data)

    graph.add_node(("internet", "none"), host="internet", priv="none", zone="internet", criticality=0)
    for host_id, host in hosts.items():
        for privilege in PRIV_ORDER:
            graph.add_node((host_id, privilege), host=host_id, priv=privilege, zone=host["zone"], criticality=host["criticality"])

    for host_id, host in hosts.items():
        service_ports = {service["name"]: service["port"] for service in host.get("services", [])}
        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability["cve"]
            if cve not in CVE_CVSS_V31:
                continue
            av, ac, pr, ui, c, integrity, availability = CVE_CVSS_V31[cve]
            access, required_privilege = pre_condition(av, pr)
            gained_privilege = vulnerability_outcome(cve, host, access)
            if gained_privilege == "none":
                continue
            lambda_val = compute_lambda(av, ac, pr, ui)
            impact = compute_cia_impact(c, integrity, availability, host["criticality"])
            factor = time_multiplier(host_id, context, hosts)

            if access == "LOCAL":
                for current_privilege in ("user", "root"):
                    if (
                        PRIV_ORDER[current_privilege] >= PRIV_ORDER[required_privilege]
                        and PRIV_ORDER[gained_privilege] > PRIV_ORDER[current_privilege]
                    ):
                        add_transition(
                            graph, (host_id, current_privilege), (host_id, gained_privilege),
                            label=cve, step_type="cve_local", transition_id=cve,
                            lambda_val=lambda_val, impact=impact, time_factor=factor,
                        )
                continue

            port = service_ports.get(vulnerability["service"], 0)
            if port <= 0:
                continue
            for source_host, destination_host, reachable_port in reachable:
                if destination_host != host_id or reachable_port != port:
                    continue
                source_privileges = ("none",) if source_host == "internet" else ("user", "root")
                for source_privilege in source_privileges:
                    if PRIV_ORDER[source_privilege] < PRIV_ORDER[required_privilege]:
                        continue
                    add_transition(
                        graph, (source_host, source_privilege), (host_id, gained_privilege),
                        label="{}:{}".format(cve, port), step_type="cve_remote", transition_id=cve,
                        lambda_val=lambda_val, impact=impact, port=port, time_factor=factor,
                    )

    for host_id, host in hosts.items():
        service_ports = {service["name"]: service["port"] for service in host.get("services", [])}
        for misconfiguration in host.get("misconfigurations", []):
            port = service_ports.get(misconfiguration["service"], 0)
            if port <= 0:
                continue
            factor = time_multiplier(host_id, context, hosts)
            impact = compute_cia_impact("L", "L", "L", host["criticality"])
            for source_host, destination_host, reachable_port in reachable:
                if destination_host != host_id or reachable_port != port:
                    continue
                for source_privilege in (("none",) if source_host == "internet" else ("user", "root")):
                    add_transition(
                        graph, (source_host, source_privilege), (host_id, misconfiguration["grants"]),
                        label="{}:{}".format(misconfiguration["id"], port), step_type="misconfiguration",
                        transition_id=misconfiguration["id"], lambda_val=0.90, impact=impact,
                        port=port, time_factor=factor,
                    )


    for trust in data["network"]["trust_relations"]:
        required = "root" if "root" in trust.get("requires", "user on source") else "user"
        destination = trust["to_host"]
        gained = trust["grants"]
        impact = compute_cia_impact("H" if gained == "root" else "L", "H" if gained == "root" else "L", "L", hosts[destination]["criticality"])
        factor = time_multiplier(destination, context, hosts)
        for source_privilege in ("user", "root"):
            if PRIV_ORDER[source_privilege] >= PRIV_ORDER[required]:
                add_transition(
                    graph, (trust["from_host"], source_privilege), (destination, gained),
                    label="{}({})".format(trust["id"], trust["type"]), step_type="trust",
                    transition_id=trust["id"], lambda_val=0.85, impact=impact, time_factor=factor,
                )

    return graph


def active_subgraph(graph: nx.MultiDiGraph, starts: Iterable[Tuple[str, str]], goals: Iterable[Tuple[str, str]]) -> nx.MultiDiGraph:
    """Keep only states that are both attacker-reachable and goal-relevant."""
    forward: Set[Tuple[str, str]] = set()
    for start in starts:
        if start in graph:
            forward.update(nx.descendants(graph, start))
            forward.add(start)
    reverse = graph.reverse(copy=False)
    backward: Set[Tuple[str, str]] = set()
    for goal in goals:
        if goal in reverse:
            backward.update(nx.descendants(reverse, goal))
            backward.add(goal)
    return graph.subgraph(forward & backward).copy()


def has_unique_hosts(node_path: Sequence[Tuple[str, str]]) -> bool:
    """Allow a consecutive local user->root escalation, but never host revisits."""
    hosts = [node[0] for node in node_path]
    compressed = [hosts[0]]
    compressed.extend(host for host in hosts[1:] if host != compressed[-1])
    return len(compressed) == len(set(compressed))


def edge_choices(graph: nx.MultiDiGraph, node_path: Sequence[Tuple[str, str]]) -> List[List[Tuple[int, Mapping[str, Any]]]]:
    """Return every parallel-edge choice for a sequence of state nodes."""
    choices: List[List[Tuple[int, Mapping[str, Any]]]] = []
    for source, destination in zip(node_path, node_path[1:]):
        alternatives = sorted(graph[source][destination].items(), key=lambda item: (item[1]["label"], item[0]))
        choices.append(alternatives)
    return choices


def enumerate_and_score_paths(graph: nx.MultiDiGraph, data: Mapping[str, Any], max_depth: int = 7) -> List[Dict[str, Any]]:
    """Enumerate and rank bounded, edge-distinct, host-acyclic attack paths.

    ``max_depth`` is mandatory and bounded to prevent exponential enumeration;
    it is persisted in the summary so result consumers cannot mistake the path
    count for an unbounded graph enumeration.
    """
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1")

    scenarios = {"S1": ("internet", "none"), "S2": ("H10", "user")}
    goals = {goal["id"]: (goal["host"], goal["privilege"]) for goal in data["goals"]}
    pruned = active_subgraph(graph, scenarios.values(), goals.values())
    topology = nx.DiGraph(pruned)  # only for state-node paths; edges remain in pruned.
    raw_paths: List[Dict[str, Any]] = []

    for scenario_id, start in scenarios.items():
        if start not in topology:
            continue
        for goal_id, goal in goals.items():
            if goal not in topology:
                continue
            for node_path in nx.all_simple_paths(topology, start, goal, cutoff=max_depth):
                if not has_unique_hosts(node_path):
                    continue
                alternatives = edge_choices(pruned, node_path)
                for selected_edges in itertools.product(*alternatives):
                    edge_keys = [key for key, _ in selected_edges]
                    edges = [edge for _, edge in selected_edges]
                    mtao = sum(edge["time_factor"] / edge["lambda_val"] for edge in edges)
                    sequence = " -> ".join(
                        ["{}({})".format(node_path[0][0], node_path[0][1][0].upper())]
                        + ["[{}] {}({})".format(edge["label"], node_path[index + 1][0], node_path[index + 1][1][0].upper()) for index, edge in enumerate(edges)]
                    )
                    raw_paths.append({
                        "scenario": scenario_id,
                        "goal": goal_id,
                        "nodes": list(node_path),
                        "edge_keys": edge_keys,
                        "edges": [edge["label"] for edge in edges],
                        "transition_ids": [edge["transition_id"] for edge in edges],
                        "sequence": sequence,
                        "steps": len(edges),
                        "mtao": round(mtao, 4),
                        "impact": round(edges[-1]["impact"], 4),
                    })

    if not raw_paths:
        return []
    fastest = min(path["mtao"] for path in raw_paths)
    for path in raw_paths:
        likelihood = fastest / path["mtao"]
        path["likelihood"] = round(likelihood, 4)
        path["risk"] = round(likelihood * path["impact"], 4)
    raw_paths.sort(key=lambda path: (-path["risk"], path["mtao"], path["sequence"]))
    for rank, path in enumerate(raw_paths, start=1):
        path["rank"] = rank
    return raw_paths


def plot_attack_graph(graph: nx.MultiDiGraph, ranked_paths: Sequence[Mapping[str, Any]], out_path: Path) -> None:
    """Render the active MultiGraph and highlight the three highest-risk paths."""
    try:
        import matplotlib.patches as mpatches
        import matplotlib.pyplot as plt
    except ImportError as exc: 
        raise RuntimeError("matplotlib is required to render output/ag/attack_graph.png") from exc

    relevant_nodes = {node for path in ranked_paths for node in path["nodes"]}
    drawing_graph = nx.DiGraph()
    for source, destination, edge in graph.edges(data=True):
        if source in relevant_nodes and destination in relevant_nodes and not drawing_graph.has_edge(source, destination):
            drawing_graph.add_edge(source, destination, label=edge["label"])

    zone_x = {"internet": 0.0, "dmz": 1.5, "corp-lan": 3.0, "dev-lan": 3.0, "mgmt": 4.5, "server-lan": 5.5, "db-zone": 7.5}
    buckets: Dict[str, List[Tuple[str, str]]] = {}
    for node in drawing_graph.nodes:
        buckets.setdefault(graph.nodes[node].get("zone", "server-lan"), []).append(node)
    positions: Dict[Tuple[str, str], Tuple[float, float]] = {}
    for zone, nodes in buckets.items():
        for index, node in enumerate(sorted(nodes)):
            positions[node] = (zone_x.get(zone, 4.0), (index - (len(nodes) - 1) / 2.0) * 1.1)

    top_paths = ranked_paths[:3]
    colours = ["#d62728", "#ff7f0e", "#9467bd"]
    highlighted = {}
    highlighted_labels = {}
    for index, path in reversed(list(enumerate(top_paths))):
        for source, destination, label in zip(path["nodes"], path["nodes"][1:], path["edges"]):
            highlighted[(source, destination)] = colours[index]
            highlighted_labels[(source, destination)] = label

    figure, axis = plt.subplots(figsize=(16, 9), dpi=300)
    background = [edge for edge in drawing_graph.edges if edge not in highlighted]
    nx.draw_networkx_edges(drawing_graph, positions, edgelist=background, edge_color="#cccccc", width=1.0, arrows=True, arrowsize=12, connectionstyle="arc3,rad=0.08", ax=axis)
    for edge, colour in highlighted.items():
        nx.draw_networkx_edges(drawing_graph, positions, edgelist=[edge], edge_color=colour, width=2.5, arrows=True, arrowsize=18, connectionstyle="arc3,rad=0.08", ax=axis)

    starts = {("internet", "none"), ("H10", "user")}
    goals = {("H20", "root"), ("H13", "root"), ("H21", "user")}
    node_colours = ["#2ca02c" if node in starts else "#e31a1c" if node in goals else "#a6cee3" for node in drawing_graph.nodes]
    nx.draw_networkx_nodes(drawing_graph, positions, node_color=node_colours, node_size=1300, edgecolors="#222222", linewidths=1.2, ax=axis)
    nx.draw_networkx_labels(drawing_graph, positions, labels={node: "{}\n({})".format(node[0], node[1].upper()) for node in drawing_graph.nodes}, font_size=8, font_weight="bold", ax=axis)
    nx.draw_networkx_edge_labels(drawing_graph, positions, edge_labels=highlighted_labels, font_size=7, ax=axis)
    legend = [
        mpatches.Patch(color="#2ca02c", label="Attacker entry state"),
        mpatches.Patch(color="#e31a1c", label="Security-goal state"),
        mpatches.Patch(color="#a6cee3", label="Intermediate privilege state"),
    ]
    legend.extend(mpatches.Patch(color=colour, label="Rank {}".format(index + 1)) for index, colour in enumerate(colours[:len(top_paths)]))
    axis.legend(handles=legend, loc="lower left", fontsize=8, framealpha=0.9)
    axis.set_title("ACME Retail Network — State-based MultiGraph Attack Graph")
    axis.axis("off")
    figure.tight_layout()
    figure.savefig(out_path, dpi=300)
    plt.close(figure)


def serializable_path(path: Mapping[str, Any]) -> Dict[str, Any]:
    """Convert tuple nodes into JSON-safe lists without losing edge identity."""
    return {key: ([list(node) for node in value] if key == "nodes" else value) for key, value in path.items()}


def run_attack_graph(
    network_path: str = "network.json",
    output_dir: str = "output/ag",
    *,
    data: Optional[Mapping[str, Any]] = None,
    max_depth: int = 7,
    render: bool = True,
) -> Dict[str, Any]:
    """Execute Task 4 and write reproducible machine-readable artifacts.

    ``data`` permits Task 5 to evaluate a mitigated in-memory copy without
    overwriting ``network.json``.  Set ``render=False`` for headless testing.
    """
    started = time.perf_counter()
    if data is None:
        with open(network_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)

    graph = build_attack_graph(data)
    paths = enumerate_and_score_paths(graph, data, max_depth=max_depth)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    counts = Counter(path["goal"] for path in paths)
    risks = {goal["id"]: max((path["risk"] for path in paths if path["goal"] == goal["id"]), default=0.0) for goal in data["goals"]}
    summary = {
        "model": "MultiGraph (state-based directed multigraph)",
        "graph_nodes": graph.number_of_nodes(),
        "graph_edges": graph.number_of_edges(),
        "reachability_tuples": len(build_service_reachability(data)),
        "path_scope": {"host_acyclic": True, "max_transitions": max_depth, "edge_distinct": True},
        "paths_per_goal": {goal["id"]: counts[goal["id"]] for goal in data["goals"]},
        "total_paths": len(paths),
        "target_risk_per_goal": risks,
        "computation_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "top_3_paths": [serializable_path(path) for path in paths[:3]],
    }

    fields = ["rank", "scenario", "goal", "steps", "mtao", "likelihood", "impact", "risk", "sequence", "edges", "transition_ids"]
    with (output / "attack_paths.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for path in paths:
            row = {field: path[field] for field in fields}
            row["edges"] = " | ".join(path["edges"])
            row["transition_ids"] = " | ".join(path["transition_ids"])
            writer.writerow(row)
    (output / "attack_paths.json").write_text(json.dumps([serializable_path(path) for path in paths], indent=2) + "\n", encoding="utf-8")
    (output / "ag_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if render and paths:
        plot_attack_graph(graph, paths, output / "attack_graph.png")
    return summary


def main() -> None:
    summary = run_attack_graph()
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
