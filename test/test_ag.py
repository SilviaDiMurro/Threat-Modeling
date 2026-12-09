"""Regression tests for Task 4's state-based MultiGraph."""

import json
import sys
import tempfile
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from ag import (  
    build_attack_graph,
    build_service_reachability,
    edge_choices,
    enumerate_and_score_paths,
    post_condition,
    pre_condition,
    run_attack_graph,
    vulnerability_outcome,
)


def load_net():
    return json.loads((ROOT / "network.json").read_text(encoding="utf-8"))


def graph_edges(graph):
    return [(source, destination, edge) for source, destination, edge in graph.edges(data=True)]


def test_cvss_preconditions_and_capability_aware_outcomes():
    data = load_net()
    hosts = {host["id"]: host for host in data["network"]["hosts"]}

    assert pre_condition("N", "N") == ("REMOTE", "none")
    assert pre_condition("L", "L") == ("LOCAL", "user")
    assert post_condition("H", "N", "N") == "root"
    assert vulnerability_outcome("CVE-2021-41773", hosts["H01"], "REMOTE") == "user"
    assert vulnerability_outcome("CVE-2021-26855", hosts["H03"], "REMOTE") == "root"
    assert vulnerability_outcome("CVE-2018-15473", hosts["H26"], "REMOTE") == "none"
    assert vulnerability_outcome("CVE-2021-43798", hosts["H27"], "REMOTE") == "none"


def test_information_disclosure_does_not_create_a_foothold_or_implicit_privilege_step():
    graph = build_attack_graph(load_net())
    transitions = [edge["transition_id"] for _, _, edge in graph_edges(graph)]

    assert "CVE-2018-15473" not in transitions
    assert "CVE-2021-43798" not in transitions
    assert not graph.has_edge(("H26", "root"), ("H26", "user"))
    assert not any(edge["step_type"] == "implicit" for _, _, edge in graph_edges(graph))


def test_trust_relations_follow_task1_assumption_a8_without_service_override():
    data = load_net()
    reachability = build_service_reachability(data)
    graph = build_attack_graph(data)
    trusts = {edge["transition_id"] for _, _, edge in graph_edges(graph) if edge["step_type"] == "trust"}

    assert ("H18", "H21", 22) not in reachability  # Task 1 service-aware result.
    assert set("T{}".format(index) for index in range(1, 10)) == trusts


def test_parallel_exploit_edges_are_not_collapsed_before_path_expansion():
    graph = nx.MultiDiGraph()
    graph.add_edge(("A", "user"), ("B", "user"), label="slow", lambda_val=0.5)
    graph.add_edge(("A", "user"), ("B", "user"), label="fast", lambda_val=1.0)

    alternatives = edge_choices(graph, [("A", "user"), ("B", "user")])
    assert len(alternatives) == 1
    assert [edge["label"] for _, edge in alternatives[0]] == ["fast", "slow"]


def test_all_goals_are_reachable_and_g3_uses_mc2_not_username_enumeration():
    data = load_net()
    paths = enumerate_and_score_paths(build_attack_graph(data), data)
    best = {goal: next(path for path in paths if path["goal"] == goal) for goal in ("G1", "G2", "G3")}

    assert all(paths)
    assert best["G1"]["scenario"] == "S2"
    assert best["G2"]["sequence"] == "H10(U) -> [CVE-2020-1472:445] H13(R)"
    assert best["G3"]["transition_ids"] == ["MC2", "T1", "T3"]
    assert "CVE-2018-15473" not in best["G3"]["transition_ids"]


def test_headless_run_writes_consistent_machine_readable_outputs():
    with tempfile.TemporaryDirectory() as directory:
        summary = run_attack_graph(
            network_path=str(ROOT / "network.json"), output_dir=directory, max_depth=7, render=False
        )
        output = Path(directory)

        assert summary["model"] == "MultiGraph (state-based directed multigraph)"
        assert summary["reachability_tuples"] == 266
        assert summary["path_scope"] == {"host_acyclic": True, "max_transitions": 7, "edge_distinct": True}
        assert summary["target_risk_per_goal"]["G2"] == 10.873
        assert (output / "attack_paths.csv").exists()
        assert (output / "attack_paths.json").exists()
        assert (output / "ag_summary.json").exists()
