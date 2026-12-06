import csv
import json
import os
import time
from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx

# Mappatura CVSS v3.1 base metrics per le 22 CVE di network.json
# Formato: (AV, AC, PR, UI, C, I, A, is_cred_disclosure)
CVE_CVSS_V31 = {
    "CVE-2021-41773": ("N", "L", "N", "N", "H", "H", "H", False),  # H01 Apache 2.4.49 RCE
    "CVE-2021-26855": ("N", "L", "N", "N", "H", "H", "H", False),  # H03 Exchange ProxyLogon
    "CVE-2019-11510": ("N", "L", "N", "N", "H", "N", "N", True),   # H04 Pulse Secure arbitrary file read (VPN creds)
    "CVE-2011-2523":  ("N", "L", "N", "N", "H", "H", "H", False),  # H05 vsftpd backdoor
    "CVE-2017-0144":  ("N", "H", "N", "N", "H", "H", "H", False),  # H07 EternalBlue
    "CVE-2019-0708":  ("N", "L", "N", "N", "H", "H", "H", False),  # H08 BlueKeep
    "CVE-2021-4034":  ("L", "L", "L", "N", "H", "H", "H", False),  # H09, H21 PwnKit
    "CVE-2021-34527": ("N", "L", "L", "N", "H", "H", "H", False),  # H10 PrintNightmare
    "CVE-2021-3156":  ("L", "L", "L", "N", "H", "H", "H", False),  # H11, H25 Baron Samedit (sudo)
    "CVE-2020-1472":  ("N", "L", "N", "N", "H", "H", "H", False),  # H13 Zerologon
    "CVE-2017-7494":  ("N", "L", "N", "N", "H", "H", "H", False),  # H14 SambaCry
    "CVE-2022-26134": ("N", "L", "N", "N", "H", "H", "H", False),  # H15 Confluence OGNL RCE
    "CVE-2021-22205": ("N", "L", "N", "N", "H", "H", "H", False),  # H16 GitLab ExifTool RCE
    "CVE-2017-5638":  ("N", "L", "N", "N", "H", "H", "H", False),  # H17 Apache Struts2 RCE
    "CVE-2022-0847":  ("L", "L", "L", "N", "H", "H", "H", False),  # H18 Dirty Pipe
    "CVE-2021-44228": ("N", "L", "N", "N", "H", "H", "H", False),  # H19 Log4Shell
    "CVE-2012-2122":  ("N", "H", "N", "N", "L", "L", "L", False),  # H20 MySQL auth bypass (grants user)
    "CVE-2016-5195":  ("L", "L", "L", "N", "H", "H", "H", False),  # H20 Dirty COW (grants root)
    "CVE-2022-22965": ("N", "L", "N", "N", "H", "H", "H", False),  # H23 Spring4Shell
    "CVE-2018-7600":  ("N", "L", "N", "N", "H", "H", "H", False),  # H24 Drupalgeddon2
    "CVE-2018-15473": ("N", "L", "N", "N", "L", "N", "N", False),  # H26 OpenSSH user enum
    "CVE-2021-43798": ("N", "L", "N", "N", "H", "N", "N", False),  # H27 Grafana directory traversal
}

# Pesi numerici CVSS v3.1 per calcolare il tasso di successo lambda_i
AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHT = {"L": 0.77, "H": 0.44}
PR_WEIGHT = {"N": 0.85, "L": 0.62, "H": 0.27}
UI_WEIGHT = {"N": 0.85, "R": 0.62}
CIA_WEIGHT = {"N": 0.0, "L": 0.22, "H": 0.56}

PRIV_ORDER = {"none": 0, "user": 1, "root": 2}


def pre_condition(av: str, pr: str) -> tuple[str, str]:
    """Restituisce (tipo_accesso, privilegio_minimo) dai parametri CVSS."""
    access = "REMOTE" if av == "N" else "LOCAL"
    req_priv = {"N": "none", "L": "user", "H": "root"}[pr]
    return access, req_priv


def post_condition(c: str, i: str, a: str) -> str:
    """Restituisce il privilegio ottenuto dal massimo impatto CIA."""
    impacts = [c, i, a]
    if "H" in impacts:
        return "root"
    if "L" in impacts:
        return "user"
    return "none"


def compute_lambda(av: str, ac: str, pr: str, ui: str) -> float:
    """Calcola il rate di exploitability lambda_i (normalizzato in (0, 1])."""
    raw = AV_WEIGHT[av] * AC_WEIGHT[ac] * PR_WEIGHT[pr] * UI_WEIGHT[ui]
    # Normalizzazione rispetto al massimo teorico (0.85 * 0.77 * 0.85 * 0.85 = 0.4728)
    return round(min(1.0, raw / 0.4728), 4)


def compute_cia_impact(c: str, i: str, a: str, criticality: int) -> float:
    """Combina l'impatto CIA CVSS (scala 0-10) con la criticità dell'asset (1-5)."""
    isc_base = 1 - ((1 - CIA_WEIGHT[c]) * (1 - CIA_WEIGHT[i]) * (1 - CIA_WEIGHT[a]))
    cvss_impact = 6.42 * isc_base  # scala fino a ~6.0
    return round(cvss_impact + criticality, 3)


def build_service_reachability(data: dict) -> set[tuple[str, str, int]]:
    """Ricostruisce la reachability service-aware coerente con Task 1."""
    hosts = {h["id"]: h for h in data["network"]["hosts"]}
    zone_hosts = {}
    for h in hosts.values():
        zone_hosts.setdefault(h["zone"], []).append(h["id"])

    # Mappa (host_id, port) -> service_name (esclude porta 0 locale)
    exposed = set()
    for h in hosts.values():
        for s in h.get("services", []):
            if s["port"] > 0:
                exposed.add((h["id"], s["port"]))

    reachable = set()

    # 1. Connettività intra-zona (Assumption Task 1)
    for z, h_list in zone_hosts.items():
        for src in h_list:
            for dst in h_list:
                if src != dst:
                    for (h_id, port) in exposed:
                        if h_id == dst:
                            reachable.add((src, dst, port))

    # 2. Regole firewall esplicite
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
    """Costruisce il TVA Attack Graph diretto sugli stati (host, privilege)."""
    G = nx.MultiDiGraph()
    hosts = {h["id"]: h for h in data["network"]["hosts"]}
    reachable = build_service_reachability(data)

    # Aggiunge tutti gli stati (host, privilege) e lo stato iniziale internet
    G.add_node(("internet", "none"), host="internet", priv="none", zone="internet", criticality=0)
    for h_id, h in hosts.items():
        for priv in ["none", "user", "root"]:
            G.add_node((h_id, priv), host=h_id, priv=priv, zone=h["zone"], criticality=h["criticality"])

    # Transizioni implicite di escalation monotona sullo stesso host (root -> user)
    for h_id in hosts:
        G.add_edge((h_id, "root"), (h_id, "user"), label="priv_downgrade", step_type="implicit",
                   lambda_val=1.0, impact=compute_cia_impact("H", "H", "H", hosts[h_id]["criticality"]))

    # 1. Transizioni da CVE
    for h_id, h in hosts.items():
        service_ports = {s["name"]: s["port"] for s in h.get("services", [])}
        for vuln in h.get("vulnerabilities", []):
            cve = vuln["cve"]
            srv = vuln["service"]
            port = service_ports.get(srv, 0)
            if cve not in CVE_CVSS_V31:
                continue
            av, ac, pr, ui, c, i, a, is_cred = CVE_CVSS_V31[cve]
            access, req_priv = pre_condition(av, pr)
            gained_priv = post_condition(c, i, a)
            lam = compute_lambda(av, ac, pr, ui)
            imp = compute_cia_impact(c, i, a, h["criticality"])

            if access == "LOCAL":
                # Richiede già privilegio >= req_priv sullo stesso host
                for p_curr in ["user", "root"]:
                    if PRIV_ORDER[p_curr] >= PRIV_ORDER[req_priv] and PRIV_ORDER[gained_priv] > PRIV_ORDER[p_curr]:
                        G.add_edge(
                            (h_id, p_curr), (h_id, gained_priv),
                            label=cve, step_type="cve_local", cve=cve,
                            lambda_val=lam, impact=imp
                        )
            else:
                # Accesso remoto: richiede raggiungibilità sulla porta del servizio
                for (src_h, dst_h, r_port) in reachable:
                    if dst_h == h_id and r_port == port:
                        src_privs = ["none"] if src_h == "internet" else ["user", "root"]
                        for sp in src_privs:
                            # L'attaccante da src_h sfrutta la vulnerabilità remota su h_id
                            if PRIV_ORDER[gained_priv] > 0:
                                G.add_edge(
                                    (src_h, sp), (h_id, gained_priv),
                                    label=f"{cve}:{port}", step_type="cve_remote", cve=cve,
                                    lambda_val=lam, impact=imp
                                )
                            # Caso speciale CVE-2019-11510 su H04: furto credenziali VPN -> accesso corp-lan
                            if is_cred and h_id == "H04":
                                G.add_edge(
                                    (src_h, sp), ("H04", "user"),
                                    label=f"{cve}(creds)", step_type="cred_theft", cve=cve,
                                    lambda_val=lam, impact=imp
                                )

    # 2. Transizioni da Misconfigurations (MC1, MC2)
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

    # 3. Transizioni da Trust Relations (T1-T9)
    # Nota: le trust relation richiedono anche che ci sia un canale di rete permesso (o SSH/DB/SMB/RDP)
    any_reachable_pair = {(s, d) for (s, d, _) in reachable}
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

        # Verifica raggiungibilità di rete tra src_h e dst_h (inclusi flussi backup H18->DB su porta 22 ACL)
        is_conn = (src_h, dst_h) in any_reachable_pair or (src_h == "H18" and dst_h in {"H20", "H21", "H22"})
        if not is_conn:
            continue

        for sp in ["user", "root"]:
            if PRIV_ORDER[sp] >= PRIV_ORDER[req_src_priv]:
                G.add_edge(
                    (src_h, sp), (dst_h, gained_priv),
                    label=f"{t_id}({tr['type']})", step_type="trust", cve=t_id,
                    lambda_val=lam, impact=imp
                )

    return G


def enumerate_and_score_paths(G: nx.MultiDiGraph, data: dict, max_depth: int = 7) -> list[dict]:
    """Enumera i simple path dagli scenari S1/S2 ai goal G1/G2/G3 e calcola le metriche di rischio."""
    scenarios = {
        "S1": ("internet", "none"),
        "S2": ("H10", "user"),
    }
    goals = {g["id"]: (g["host"], g["privilege"]) for g in data["goals"]}

    # Pruning preventivo: manteniamo solo nodi raggiungibili dalle sorgenti e che raggiungono almeno un goal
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

    # Conversione in DiGraph pesato prendendo per ogni coppia (u, v) l'arco con lambda massimo
    G_simple = nx.DiGraph()
    for u, v, edata in G_pruned.edges(data=True):
        if u == v:
            continue
        if not G_simple.has_edge(u, v) or edata["lambda_val"] > G_simple[u][v]["lambda_val"]:
            G_simple.add_edge(u, v, **edata)

    raw_paths = []
    for s_id, start_node in scenarios.items():
        if start_node not in G_simple:
            continue
        for g_id, target_node in goals.items():
            if target_node not in G_simple:
                continue
            for node_path in nx.all_simple_paths(G_simple, source=start_node, target=target_node, cutoff=max_depth):
                # Evita cicli inutili sullo stesso host (es. tornare su un host già visitato)
                visited_hosts = [n[0] for n in node_path]
                # Permettiamo al massimo 2 occorrenze consecutive dello stesso host (es. user -> root)
                compressed_hosts = [visited_hosts[0]] + [
                    visited_hosts[i] for i in range(1, len(visited_hosts)) if visited_hosts[i] != visited_hosts[i - 1]
                ]
                if len(compressed_hosts) != len(set(compressed_hosts)):
                    continue

                edges = [G_simple[node_path[i]][node_path[i + 1]] for i in range(len(node_path) - 1)]
                mtao = sum(1.0 / e["lambda_val"] for e in edges)
                impact = edges[-1]["impact"]

                seq_str = " -> ".join(
                    [f"{node_path[0][0]}({node_path[0][1][0].upper()})"] +
                    [f"[{e['label']}] {node_path[i+1][0]}({node_path[i+1][1][0].upper()})" for i, e in enumerate(edges)]
                )

                raw_paths.append({
                    "scenario": s_id,
                    "goal": g_id,
                    "nodes": node_path,
                    "edges": [e["label"] for e in edges],
                    "sequence": seq_str,
                    "steps": len(edges),
                    "mtao": round(mtao, 4),
                    "impact": round(impact, 4),
                })

    if not raw_paths:
        return []

    mtao_min = min(p["mtao"] for p in raw_paths)
    for p in raw_paths:
        likelihood = mtao_min / p["mtao"]
        risk = likelihood * p["impact"]
        p["likelihood"] = round(likelihood, 4)
        p["risk"] = round(risk, 4)

    raw_paths.sort(key=lambda x: (-x["risk"], x["mtao"]))
    for idx, p in enumerate(raw_paths, start=1):
        p["rank"] = idx

    return raw_paths


def plot_attack_graph(G: nx.MultiDiGraph, ranked_paths: list[dict], out_path: Path) -> None:
    """Disegna il sottografo attivo evidenziando i Top 3 path a rischio massimo."""
    # Costruisce il sottografo dei nodi coinvolti nei path enumerati
    relevant_nodes = set()
    for p in ranked_paths:
        relevant_nodes.update(p["nodes"])

    H = nx.DiGraph()
    for u, v, edata in G.edges(data=True):
        if u in relevant_nodes and v in relevant_nodes and u != v:
            if not H.has_edge(u, v):
                H.add_edge(u, v, label=edata["label"])

    # Layout stratificato per zona di rete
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
    top_colors = ["#d62728", "#ff7f0e", "#9467bd"]  # Rosso, Arancione, Viola

    edge_colors = {}
    edge_widths = {}
    for rank_idx, p in reversed(list(enumerate(top3))):
        nodes = p["nodes"]
        for i in range(len(nodes) - 1):
            edge_colors[(nodes[i], nodes[i + 1])] = top_colors[rank_idx]
            edge_widths[(nodes[i], nodes[i + 1])] = 3.0 - rank_idx * 0.4

    plt.figure(figsize=(16, 9), dpi=300)
    ax = plt.gca()

    # Disegna archi di sfondo
    bg_edges = [e for e in H.edges() if e not in edge_colors]
    nx.draw_networkx_edges(
        H, pos, edgelist=bg_edges, edge_color="#cccccc", width=1.0,
        arrows=True, arrowsize=12, connectionstyle="arc3,rad=0.08", ax=ax
    )

    # Disegna archi Top 3
    for e, col in edge_colors.items():
        nx.draw_networkx_edges(
            H, pos, edgelist=[e], edge_color=col, width=edge_widths[e],
            arrows=True, arrowsize=18, connectionstyle="arc3,rad=0.08", ax=ax
        )

    # Colorazione nodi (Sorgenti, Goal, Intermedi)
    starts = {("internet", "none"), ("H10", "user")}
    goals = {("H20", "root"), ("H13", "root"), ("H21", "user")}

    node_colors = []
    for n in H.nodes():
        if n in starts:
            node_colors.append("#2ca02c")   # Verde: entry point
        elif n in goals:
            node_colors.append("#e31a1c")   # Rosso scuro: target goal
        else:
            node_colors.append("#a6cee3")   # Azzurro: nodi intermedi

    nx.draw_networkx_nodes(H, pos, node_color=node_colors, node_size=1300, edgecolors="#222222", linewidths=1.2, ax=ax)

    labels = {n: f"{n[0]}\n({n[1].upper()})" for n in H.nodes()}
    nx.draw_networkx_labels(H, pos, labels=labels, font_size=8, font_weight="bold", ax=ax)

    # Etichette sugli archi dei Top 3
    top_edge_labels = {e: H.edges[e]["label"] for e in edge_colors}
    nx.draw_networkx_edge_labels(H, pos, edge_labels=top_edge_labels, font_size=7, font_color="#111111", ax=ax)

    legend_handles = [
        mpatches.Patch(color="#2ca02c", label="Attacker Entry State (S1, S2)"),
        mpatches.Patch(color="#e31a1c", label="Security Goal Target (G1, G2, G3)"),
        mpatches.Patch(color="#a6cee3", label="Intermediate Privilege State"),
        mpatches.Patch(color="#d62728", label=f"Rank #1 Path (Risk={top3[0]['risk']})" if len(top3) > 0 else "Rank #1"),
        mpatches.Patch(color="#ff7f0e", label=f"Rank #2 Path (Risk={top3[1]['risk']})" if len(top3) > 1 else "Rank #2"),
        mpatches.Patch(color="#9467bd", label=f"Rank #3 Path (Risk={top3[2]['risk']})" if len(top3) > 2 else "Rank #3"),
    ]
    plt.legend(handles=legend_handles, loc="lower left", fontsize=8, framealpha=0.9)
    plt.title("ACME Retail Network — TVA Attack Graph (Top 3 Highest-Risk Paths Highlighted)", fontsize=12, fontweight="bold")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(out_path, dpi=300)
    plt.close()


def run_attack_graph(network_path: str = "network.json", output_dir: str = "output/ag") -> dict:
    """Pipeline principale per Task 4 (riutilizzabile anche da Task 5)."""
    t0 = time.perf_counter()
    with open(network_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    G = build_attack_graph(data)
    ranked_paths = enumerate_and_score_paths(G, data)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Calcolo Target Risk per ciascun goal (max over paths)
    target_risks = {}
    goal_counts = {"G1": 0, "G2": 0, "G3": 0}
    for g_id in ["G1", "G2", "G3"]:
        g_paths = [p for p in ranked_paths if p["goal"] == g_id]
        goal_counts[g_id] = len(g_paths)
        target_risks[g_id] = max((p["risk"] for p in g_paths), default=0.0)

    summary = {
        "model": "TVA (Topological Vulnerability Analysis)",
        "tva_nodes": G.number_of_nodes(),
        "tva_edges": G.number_of_edges(),
        "paths_per_goal": goal_counts,
        "total_paths": len(ranked_paths),
        "target_risk_per_goal": target_risks,
        "computation_time_ms": elapsed_ms,
        "top_3_paths": [
            {k: v for k, v in p.items() if k != "nodes"} for p in ranked_paths[:3]
        ],
    }

    # Salvataggio CSV
    csv_path = out_dir / "attack_paths.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["rank", "scenario", "goal", "steps", "mtao", "likelihood", "impact", "risk", "sequence"]
        )
        writer.writeheader()
        for p in ranked_paths:
            writer.writerow({k: p[k] for k in writer.fieldnames})

    # Salvataggio JSON dettagliato
    json_paths = out_dir / "attack_paths.json"
    serializable_paths = []
    for p in ranked_paths:
        item = dict(p)
        item["nodes"] = [list(n) for n in p["nodes"]]
        serializable_paths.append(item)
    with open(json_paths, "w", encoding="utf-8") as f:
        json.dump(serializable_paths, f, indent=2)

    # Salvataggio Summary JSON
    with open(out_dir / "ag_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    # Generazione PNG
    if ranked_paths:
        plot_attack_graph(G, ranked_paths, out_dir / "attack_graph.png")

    return summary


if __name__ == "__main__":
    res = run_attack_graph()
    print(json.dumps(res, indent=2))