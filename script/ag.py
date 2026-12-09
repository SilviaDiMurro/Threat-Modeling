import csv
import json
import time
from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx

# CVSS v3.1 base metrics and technical capability mapping for the 22 CVEs in network.json
# Format: (AV, AC, PR, UI, C, I, A, capability_override)
# capability_override: None (use CIA impact), "none" (info disclosure only), "user" (foothold/creds), "root"
CVE_CVSS_V31 = {
    "CVE-2021-41773": ("N", "L", "N", "N", "H", "H", "H", None),    # H01 Apache 2.4.49 RCE -> root
    "CVE-2021-26855": ("N", "L", "N", "N", "H", "H", "H", None),    # H03 Exchange ProxyLogon RCE -> root
    "CVE-2019-11510": ("N", "L", "N", "N", "H", "N", "N", "user"),  # H04 Pulse Secure arbitrary file read (VPN creds -> user, no root)
    "CVE-2011-2523":  ("N", "L", "N", "N", "H", "H", "H", None),    # H05 vsftpd backdoor RCE -> root
    "CVE-2017-0144":  ("N", "H", "N", "N", "H", "H", "H", None),    # H07 EternalBlue RCE -> root
    "CVE-2019-0708":  ("N", "L", "N", "N", "H", "H", "H", None),    # H08 BlueKeep RCE -> root
    "CVE-2021-4034":  ("L", "L", "L", "N", "H", "H", "H", None),    # H09, H21 PwnKit LPE -> root
    "CVE-2021-34527": ("N", "L", "L", "N", "H", "H", "H", None),    # H10 PrintNightmare RCE -> root
    "CVE-2021-3156":  ("L", "L", "L", "N", "H", "H", "H", None),    # H11, H25 Baron Samedit (sudo) LPE -> root
    "CVE-2020-1472":  ("N", "L", "N", "N", "H", "H", "H", None),    # H13 Zerologon -> root
    "CVE-2017-7494":  ("N", "L", "N", "N", "H", "H", "H", None),    # H14 SambaCry RCE -> root
    "CVE-2022-26134": ("N", "L", "N", "N", "H", "H", "H", None),    # H15 Confluence OGNL RCE -> root
    "CVE-2021-22205": ("N", "L", "N", "N", "H", "H", "H", None),    # H16 GitLab ExifTool RCE -> root
    "CVE-2017-5638":  ("N", "L", "N", "N", "H", "H", "H", None),    # H17 Apache Struts2 RCE -> root
    "CVE-2022-0847":  ("L", "L", "L", "N", "H", "H", "H", None),    # H18 Dirty Pipe LPE -> root
    "CVE-2021-44228": ("N", "L", "N", "N", "H", "H", "H", None),    # H19 Log4Shell RCE -> root
    "CVE-2012-2122":  ("N", "H", "N", "N", "L", "L", "L", "user"),  # H20 MySQL auth bypass -> user
    "CVE-2016-5195":  ("L", "L", "L", "N", "H", "H", "H", None),    # H20 Dirty COW LPE -> root
    "CVE-2022-22965": ("N", "L", "N", "N", "H", "H", "H", None),    # H23 Spring4Shell RCE -> root
    "CVE-2018-7600":  ("N", "L", "N", "N", "H", "H", "H", None),    # H24 Drupalgeddon2 RCE -> root
    "CVE-2018-15473": ("N", "L", "N", "N", "L", "N", "N", "none"),  # H26 OpenSSH username enumeration (info disclosure -> none)
    "CVE-2021-43798": ("N", "L", "N", "N", "H", "N", "N", "none"),  # H27 Grafana directory traversal (info disclosure -> none)
}

AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHT = {"L": 0.77, "H": 0.44}
PR_WEIGHT = {"N": 0.85, "L": 0.62, "H": 0.27}
UI_WEIGHT = {"N": 0.85, "R": 0.62}
CIA_WEIGHT = {"N": 0.0, "L": 0.22, "H": 0.56}

PRIV_ORDER = {"none": 0, "user": 1, "root": 2}


def pre_condition(av: str, pr: str) -> tuple[str, str]:
    """Return (access_type, minimum_privilege) from CVSS parameters."""
    access = "REMOTE" if av == "N" else "LOCAL"
    req_priv = {"N": "none", "L": "user", "H": "root"}[pr]
    return access, req_priv


def post_condition(c: str, i: str, a: str, capability_override: str | None = None) -> str:
    """Return the gained privilege using technical capability overrides and CIA impact abstraction."""
    if capability_override is not None:
        return capability_override
    impacts = [c, i, a]
    if "H" in impacts:
        return "root"
    if "L" in impacts:
        return "user"
    return "none"


def compute_lambda(av: str, ac: str, pr: str, ui: str) -> float:
    """Compute the normalized exploitability rate lambda_i in (0, 1]."""
    raw = AV_WEIGHT[av] * AC_WEIGHT[ac] * PR_WEIGHT[pr] * UI_WEIGHT[ui]
    # Normalize against the theoretical maximum (0.85 * 0.77 * 0.85 * 0.85 = 0.4728)
    return round(min(1.0, raw / 0.4728), 4)


def compute_cia_impact(c: str, i: str, a: str, criticality: int) -> float:
    """Combine the CVSS CIA impact score with the asset criticality (1-5)."""
    isc_base = 1 - ((1 - CIA_WEIGHT[c]) * (1 - CIA_WEIGHT[i]) * (1 - CIA_WEIGHT[a]))
    cvss_impact = 6.42 * isc_base
    return round(cvss_impact + criticality, 3)


def build_service_reachability(data: dict) -> set[tuple[str, str, int]]:
    """Reconstruct port-level service-aware reachability consistent with Task 1 (266 tuples)."""
    hosts = {h["id"]: h for h in data["network"]["hosts"]}
    zone_hosts = {}
    for h in hosts.values():
        zone_hosts.setdefault(h["zone"], []).append(h["id"])

    exposed = set()
    for h in hosts.values():
        for s in h.get("services", []):
            if s["port"] > 0:
                exposed.add((h["id"], s["port"]))

    reachable = set()

    # 1. Intra-zone connectivity (Assumption A3 / Task 1)
    for z, h_list in zone_hosts.items():
        for src in h_list:
            for dst in h_list:
                if src != dst:
                    for (h_id, port) in exposed:
                        if h_id == dst:
                            reachable.add((src, dst, port))

    # 2. Explicit firewall allow rules
    for rule in data["network"]["firewall_rules"]:
        if rule["action"] != "allow":
            continue
        src_zone = rule["src_zone"]
        dst_zone = rule["dst_zone"]
        srcs = ["internet"] if src_zone == "internet" else (
            [rule["src_host"]] if rule["src_host"] != "*" else zone_hosts.get(src_zone, [])
        )
        dsts = (
            [rule["dst_host"]] if rule["dst_host"] != "*" else zone_hosts.get(dst_zone, [])
        )
        for s in srcs:
            for d in dsts:
                if s == d:
                    continue
                for p in rule["ports"]:
                    if (d, p) in exposed:
                        reachable.add((s, d, p))

    return reachable


def build_attack_graph(data: dict) -> nx.MultiDiGraph:
    """Build the directed MultiGraph attack graph over (host, privilege) states."""
    G = nx.MultiDiGraph()
    hosts = {h["id"]: h for h in data["network"]["hosts"]}
    reachable = build_service_reachability(data)

    G.add_node(("internet", "none"), host="internet", priv="none", zone="internet", criticality=0)
    for h_id, h in hosts.items():
        for priv in ["none", "user", "root"]:
            G.add_node((h_id, priv), host=h_id, priv=priv, zone=h["zone"], criticality=h["criticality"])

    # Privilege monotonicity (root satisfies user prerequisites) is enforced directly in outgoing edges;
    # no artificial priv_downgrade edges are added.

    # 1. CVE exploit transitions (18 remote host-level instances, 6 local escalation instances)
    for h_id, h in hosts.items():
        service_ports = {s["name"]: s["port"] for s in h.get("services", [])}
        for vuln in h.get("vulnerabilities", []):
            cve = vuln["cve"]
            srv = vuln["service"]
            port = service_ports.get(srv, 0)
            if cve not in CVE_CVSS_V31:
                continue
            av, ac, pr, ui, c, i, a, cap_override = CVE_CVSS_V31[cve]
            access, req_priv = pre_condition(av, pr)
            gained_priv = post_condition(c, i, a, cap_override)

            # Information-disclosure-only vulnerabilities (e.g., CVE-2018-15473, CVE-2021-43798) grant no privilege
            if gained_priv == "none":
                continue

            lam = compute_lambda(av, ac, pr, ui)
            imp = compute_cia_impact(c, i, a, h["criticality"])

            if access == "LOCAL":
                for p_curr in ["user", "root"]:
                    if PRIV_ORDER[p_curr] >= PRIV_ORDER[req_priv] and PRIV_ORDER[gained_priv] > PRIV_ORDER[p_curr]:
                        G.add_edge(
                            (h_id, p_curr), (h_id, gained_priv),
                            label=cve, step_type="cve_local", cve=cve,
                            lambda_val=lam, impact=imp
                        )
            else:
                edge_label = f"{cve}(creds)" if cap_override == "user" and h_id == "H04" else f"{cve}:{port}"
                step_kind = "cred_theft" if cap_override == "user" and h_id == "H04" else "cve_remote"
                for (src_h, dst_h, r_port) in reachable:
                    if dst_h == h_id and r_port == port:
                        src_privs = ["none"] if src_h == "internet" else ["user", "root"]
                        for sp in src_privs:
                            G.add_edge(
                                (src_h, sp), (h_id, gained_priv),
                                label=edge_label, step_type=step_kind, cve=cve,
                                lambda_val=lam, impact=imp
                            )

    # 2. Misconfiguration transitions (MC1, MC2)
    for h_id, h in hosts.items():
        service_ports = {s["name"]: s["port"] for s in h.get("services", [])}
        for mc in h.get("misconfigurations", []):
            mc_id = mc["id"]
            port = service_ports.get(mc["service"], 0)
            gained_priv = mc["grants"]
            lam = 0.90
            imp = compute_cia_impact("L", "L", "L", h["criticality"])
            for (src_h, dst_h, r_port) in reachable:
                if dst_h == h_id and r_port == port:
                    src_privs = ["none"] if src_h == "internet" else ["user", "root"]
                    for sp in src_privs:
                        G.add_edge(
                            (src_h, sp), (h_id, gained_priv),
                            label=f"{mc_id}:{port}", step_type="misconfig", cve=mc_id,
                            lambda_val=lam, impact=imp
                        )

    # 3. Trust relation transitions (T1-T9)
    # Consistent with Task 1, declared trust relations are directional credential/authorization actions
    # and do not require an additional service-port reachability edge.
    for tr in data["network"]["trust_relations"]:
        t_id = tr["id"]
        src_h = tr["from_host"]
        dst_h = tr["to_host"]
        gained_priv = tr["grants"]
        req_str = tr.get("requires", "user on source")
        req_src_priv = "root" if "root" in req_str else "user"
        lam = 0.85
        imp = compute_cia_impact(
            "H" if gained_priv == "root" else "L",
            "H" if gained_priv == "root" else "L",
            "L",
            hosts[dst_h]["criticality"]
        )

        for sp in ["user", "root"]:
            if PRIV_ORDER[sp] >= PRIV_ORDER[req_src_priv]:
                G.add_edge(
                    (src_h, sp), (dst_h, gained_priv),
                    label=f"{t_id}({tr['type']})", step_type="trust", cve=t_id,
                    lambda_val=lam, impact=imp
                )

    return G


def enumerate_and_score_paths(G: nx.MultiDiGraph, data: dict, max_depth: int = 7) -> list[dict]:
    """Enumerate simple host-acyclic edge paths on the MultiDiGraph up to max_depth and compute risk metrics."""
    scenarios = {
        "S1": ("internet", "none"),
        "S2": ("H10", "user"),
    }
    goals = {g["id"]: (g["host"], g["privilege"]) for g in data["goals"]}

    # Forward-backward reachability pruning
    forward_nodes = set()
    for start_node in scenarios.values():
        if start_node in G:
            forward_nodes |= nx.descendants(G, start_node) | {start_node}

    backward_nodes = set()
    G_rev = G.reverse(copy=False)
    for target_node in goals.values():
        if target_node in G_rev:
            backward_nodes |= nx.descendants(G_rev, target_node) | {target_node}

    active_nodes = forward_nodes & backward_nodes
    G_pruned = G.subgraph(active_nodes).copy()

    # Preserve all parallel edges in G_pruned (do not collapse MultiDiGraph into DiGraph)
    adj: dict[tuple[str, str], list[tuple[tuple[str, str], int, dict]]] = {}
    for u, v, key, edata in G_pruned.edges(keys=True, data=True):
        if u == v:
            continue
        adj.setdefault(u, []).append((v, key, edata))

    raw_paths = []

    def dfs(
        curr: tuple[str, str],
        target: tuple[str, str],
        s_id: str,
        g_id: str,
        node_path: list[tuple[str, str]],
        edge_list: list[dict],
        visited_hosts: set[str],
    ) -> None:
        if curr == target:
            mtao = sum(1.0 / e["lambda_val"] for e in edge_list)
            impact = edge_list[-1]["impact"]
            seq_str = " -> ".join(
                [f"{node_path[0][0]}({node_path[0][1][0].upper()})"] +
                [f"[{e['label']}] {node_path[i+1][0]}({node_path[i+1][1][0].upper()})" for i, e in enumerate(edge_list)]
            )
            raw_paths.append({
                "scenario": s_id,
                "goal": g_id,
                "nodes": list(node_path),
                "edges": [e["label"] for e in edge_list],
                "edge_ids": [e.get("cve", e["label"]) for e in edge_list],
                "sequence": seq_str,
                "steps": len(edge_list),
                "mtao": round(mtao, 4),
                "impact": round(impact, 4),
            })
            return

        if len(edge_list) >= max_depth:
            return

        for nxt, _key, edata in adj.get(curr, []):
            nxt_host = nxt[0]
            # Enforce host-acyclic walks: allow same-host escalation (user -> root) but never revisit a left host
            if nxt_host != curr[0] and nxt_host in visited_hosts:
                continue
            if nxt in node_path:
                continue

            added_host = nxt_host not in visited_hosts
            if added_host:
                visited_hosts.add(nxt_host)
            node_path.append(nxt)
            edge_list.append(edata)

            dfs(nxt, target, s_id, g_id, node_path, edge_list, visited_hosts)

            edge_list.pop()
            node_path.pop()
            if added_host:
                visited_hosts.remove(nxt_host)

    for s_id, start_node in scenarios.items():
        if start_node not in G_pruned:
            continue
        for g_id, target_node in goals.items():
            if target_node not in G_pruned:
                continue
            dfs(start_node, target_node, s_id, g_id, [start_node], [], {start_node[0]})

    if not raw_paths:
        return []

    mtao_min = min(p["mtao"] for p in raw_paths)
    for p in raw_paths:
        likelihood = mtao_min / p["mtao"]
        risk = likelihood * p["impact"]
        p["likelihood"] = round(likelihood, 4)
        p["risk"] = round(risk, 4)

    raw_paths.sort(key=lambda x: (-x["risk"], x["mtao"], x["sequence"]))
    for idx, p in enumerate(raw_paths, start=1):
        p["rank"] = idx

    return raw_paths


def plot_attack_graph(G: nx.MultiDiGraph, ranked_paths: list[dict], out_path: Path) -> None:
    """Plot the active MultiGraph subgraph highlighting the top 3 highest-risk attack paths."""
    relevant_nodes = set()
    for p in ranked_paths:
        relevant_nodes.update(p["nodes"])

    H = nx.DiGraph()
    for u, v, edata in G.edges(data=True):
        if u in relevant_nodes and v in relevant_nodes and u != v:
            if not H.has_edge(u, v):
                H.add_edge(u, v, label=edata["label"])

    zone_x = {
        "internet": 0.0,
        "dmz": 1.5,
        "corp-lan": 3.0,
        "dev-lan": 3.0,
        "mgmt": 4.5,
        "server-lan": 5.5,
        "db-zone": 7.5,
    }

    pos = {}
    zone_buckets = {}
    for n in H.nodes():
        z = G.nodes[n].get("zone", "server-lan")
        zone_buckets.setdefault(z, []).append(n)

    for z, nodes_in_z in zone_buckets.items():
        nodes_in_z.sort()
        total = len(nodes_in_z)
        for idx, n in enumerate(nodes_in_z):
            y = (idx - (total - 1) / 2.0) * 1.1
            pos[n] = (zone_x.get(z, 4.0), y)

    top3 = ranked_paths[:3]
    top_colors = ["#d62728", "#ff7f0e", "#9467bd"]

    edge_colors = {}
    edge_widths = {}
    edge_labels_top = {}
    for rank_idx, p in reversed(list(enumerate(top3))):
        nodes = p["nodes"]
        labels = p["edges"]
        for i in range(len(nodes) - 1):
            edge_colors[(nodes[i], nodes[i + 1])] = top_colors[rank_idx]
            edge_widths[(nodes[i], nodes[i + 1])] = 3.0 - rank_idx * 0.4
            edge_labels_top[(nodes[i], nodes[i + 1])] = labels[i]

    plt.figure(figsize=(16, 9), dpi=300)
    ax = plt.gca()

    bg_edges = [e for e in H.edges() if e not in edge_colors]
    nx.draw_networkx_edges(
        H, pos, edgelist=bg_edges, edge_color="#cccccc", width=1.0,
        arrows=True, arrowsize=12, connectionstyle="arc3,rad=0.08", ax=ax
    )

    for e, col in edge_colors.items():
        nx.draw_networkx_edges(
            H, pos, edgelist=[e], edge_color=col, width=edge_widths[e],
            arrows=True, arrowsize=18, connectionstyle="arc3,rad=0.08", ax=ax
        )

    starts = {("internet", "none"), ("H10", "user")}
    goals = {("H20", "root"), ("H13", "root"), ("H21", "user")}

    node_colors = []
    for n in H.nodes():
        if n in starts:
            node_colors.append("#2ca02c")
        elif n in goals:
            node_colors.append("#e31a1c")
        else:
            node_colors.append("#a6cee3")

    nx.draw_networkx_nodes(H, pos, node_color=node_colors, node_size=1300, edgecolors="#222222", linewidths=1.2, ax=ax)

    labels = {n: f"{n[0]}\n({n[1].upper()})" for n in H.nodes()}
    nx.draw_networkx_labels(H, pos, labels=labels, font_size=8, font_weight="bold", ax=ax)

    nx.draw_networkx_edge_labels(H, pos, edge_labels=edge_labels_top, font_size=7, font_color="#111111", ax=ax)

    legend_handles = [
        mpatches.Patch(color="#2ca02c", label="Attacker Entry State (S1, S2)"),
        mpatches.Patch(color="#e31a1c", label="Security Goal Target (G1, G2, G3)"),
        mpatches.Patch(color="#a6cee3", label="Intermediate Privilege State"),
        mpatches.Patch(color="#d62728", label=f"Rank #1 Path (Risk={top3[0]['risk']})" if len(top3) > 0 else "Rank #1"),
        mpatches.Patch(color="#ff7f0e", label=f"Rank #2 Path (Risk={top3[1]['risk']})" if len(top3) > 1 else "Rank #2"),
        mpatches.Patch(color="#9467bd", label=f"Rank #3 Path (Risk={top3[2]['risk']})" if len(top3) > 2 else "Rank #3"),
    ]
    plt.legend(handles=legend_handles, loc="lower left", fontsize=8, framealpha=0.9)
    plt.title("ACME Retail Network — MultiGraph Attack Graph (Top 3 Highest-Risk Paths Highlighted)", fontsize=12, fontweight="bold")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()


def run_attack_graph(network_path: str = "network.json", output_dir: str = "output/ag", max_depth: int = 7) -> dict:
    """Main execution pipeline for Task 4 (also reusable by Task 5)."""
    t0 = time.perf_counter()
    with open(network_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    G = build_attack_graph(data)
    ranked_paths = enumerate_and_score_paths(G, data, max_depth=max_depth)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    target_risks = {}
    goal_counts = {"G1": 0, "G2": 0, "G3": 0}
    best_per_goal = {}
    for g_id in ["G1", "G2", "G3"]:
        g_paths = [p for p in ranked_paths if p["goal"] == g_id]
        goal_counts[g_id] = len(g_paths)
        target_risks[g_id] = max((p["risk"] for p in g_paths), default=0.0)
        if g_paths:
            best_per_goal[g_id] = {k: v for k, v in g_paths[0].items() if k != "nodes"}

    depth_distribution = {}
    for p in ranked_paths:
        d = str(p["steps"])
        depth_distribution[d] = depth_distribution.get(d, 0) + 1

    summary = {
        "model": "MultiGraph",
        "max_depth": max_depth,
        "multigraph_nodes": G.number_of_nodes(),
        "multigraph_edges": G.number_of_edges(),
        "paths_per_goal": goal_counts,
        "total_paths": len(ranked_paths),
        "depth_distribution": depth_distribution,
        "target_risk_per_goal": target_risks,
        "best_path_per_goal": best_per_goal,
        "computation_time_ms": elapsed_ms,
        "top_3_paths": [
            {k: v for k, v in p.items() if k != "nodes"} for p in ranked_paths[:3]
        ],
    }

    csv_path = out_dir / "attack_paths.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["rank", "scenario", "goal", "steps", "mtao", "likelihood", "impact", "risk", "sequence"]
        )
        writer.writeheader()
        for p in ranked_paths:
            writer.writerow({k: p[k] for k in writer.fieldnames})

    json_paths = out_dir / "attack_paths.json"
    serializable_paths = []
    for p in ranked_paths:
        item = dict(p)
        item["nodes"] = [list(n) for n in p["nodes"]]
        serializable_paths.append(item)
    with open(json_paths, "w", encoding="utf-8") as f:
        json.dump(serializable_paths, f, indent=2)

    with open(out_dir / "ag_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    if ranked_paths:
        plot_attack_graph(G, ranked_paths, out_dir / "attack_graph.png")

    return summary


if __name__ == "__main__":
    res = run_attack_graph()
    print(json.dumps(res, indent=2))