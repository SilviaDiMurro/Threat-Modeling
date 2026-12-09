import json
from pathlib import Path
import sys
import networkx as nx

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "script"))

from ag import (
    CVE_CVSS_V31,
    pre_condition,
    post_condition,
    build_attack_graph,
    enumerate_and_score_paths,
    run_attack_graph,
)


def load_net():
    with open(ROOT_DIR / "network.json", "r", encoding="utf-8") as f:
        return json.load(f)


def test_cvss_pre_post_and_capability_overrides():
    assert pre_condition("N", "N") == ("REMOTE", "none")
    assert pre_condition("L", "L") == ("LOCAL", "user")
    assert post_condition("H", "N", "N") == "root"
    assert post_condition("L", "L", "N") == "user"
    assert post_condition("N", "N", "N") == "none"

    # Technical capability overrides: info disclosure -> none, file/cred disclosure -> user (no root)
    assert post_condition(*CVE_CVSS_V31["CVE-2018-15473"][4:8]) == "none"
    assert post_condition(*CVE_CVSS_V31["CVE-2021-43798"][4:8]) == "none"
    assert post_condition(*CVE_CVSS_V31["CVE-2019-11510"][4:8]) == "user"
    assert post_condition(*CVE_CVSS_V31["CVE-2012-2122"][4:8]) == "user"


def test_no_artificial_downgrades_and_info_disclosure_excluded():
    data = load_net()
    G = build_attack_graph(data)
    assert isinstance(G, nx.MultiDiGraph)

    edge_cves = {edata.get("cve") for _, _, edata in G.edges(data=True)}
    edge_types = {edata.get("step_type") for _, _, edata in G.edges(data=True)}

    # No synthetic priv_downgrade edges
    assert "implicit" not in edge_types
    # Information-disclosure-only CVEs must not create privilege transitions
    assert "CVE-2018-15473" not in edge_cves
    assert "CVE-2021-43798" not in edge_cves
    # H04 arbitrary file read grants user creds, never root
    h04_root_edges = [e for _, v, e in G.edges(data=True) if v == ("H04", "root")]
    assert len(h04_root_edges) == 0


def test_unreachable_and_patched_hosts_excluded():
    data = load_net()
    G = build_attack_graph(data)
    paths = enumerate_and_score_paths(G, data)
    all_visited_hosts = {node[0] for p in paths for node in p["nodes"]}
    for excluded in ["H09", "H02", "H06", "H22"]:
        assert excluded not in all_visited_hosts


def test_all_goals_reachable_and_ranked():
    out_dir = ROOT_DIR / "output" / "ag"
    summary = run_attack_graph(
        network_path=str(ROOT_DIR / "network.json"),
        output_dir=str(out_dir),
    )
    assert summary["model"] == "MultiGraph"
    assert summary["total_paths"] > 0
    assert summary["paths_per_goal"]["G1"] >= 1
    assert summary["paths_per_goal"]["G2"] >= 1
    assert summary["paths_per_goal"]["G3"] >= 1
    assert summary["target_risk_per_goal"]["G2"] == 10.873
    assert (out_dir / "attack_graph.png").exists()
    assert (out_dir / "attack_paths.csv").exists()
    assert (out_dir / "attack_paths.json").exists()
    assert (out_dir / "ag_summary.json").exists()


def test_mtao_and_risk_monotonicity():
    data = load_net()
    G = build_attack_graph(data)
    paths = enumerate_and_score_paths(G, data)
    for i in range(len(paths) - 1):
        assert paths[i]["risk"] >= paths[i + 1]["risk"]
    for p in paths:
        assert p["mtao"] > 0
        assert 0 < p["likelihood"] <= 1.0
        assert p["risk"] > 0