import json
from pathlib import Path
import sys

# Assicura che la cartella script sia importabile
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "script"))

from ag import (
    pre_condition,
    post_condition,
    build_attack_graph,
    enumerate_and_score_paths,
    run_attack_graph,
)


def load_net():
    with open("network.json", "r", encoding="utf-8") as f:
        return json.load(f)


def test_cvss_pre_post_conditions():
    assert pre_condition("N", "N") == ("REMOTE", "none")
    assert pre_condition("L", "L") == ("LOCAL", "user")
    assert post_condition("H", "N", "N") == "root"
    assert post_condition("L", "L", "N") == "user"
    assert post_condition("N", "N", "N") == "none"


def test_unreachable_and_patched_hosts_excluded():
    data = load_net()
    G = build_attack_graph(data)
    paths = enumerate_and_score_paths(G, data)
    all_visited_hosts = {node[0] for p in paths for node in p["nodes"]}
    # H09 è isolato (porta 0); H02, H06, H22 sono patchati senza CVE
    for excluded in ["H09", "H02", "H06", "H22"]:
        assert excluded not in all_visited_hosts


def test_all_goals_reachable_and_ranked():
    summary = run_attack_graph()
    assert summary["total_paths"] > 0
    assert summary["paths_per_goal"]["G1"] >= 1
    assert summary["paths_per_goal"]["G2"] >= 1
    assert summary["paths_per_goal"]["G3"] >= 1
    assert Path("output/ag/attack_graph.png").exists()
    assert Path("output/ag/attack_paths.csv").exists()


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