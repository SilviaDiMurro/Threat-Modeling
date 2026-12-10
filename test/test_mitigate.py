"""Regression tests for Task 5 mitigation application and selection."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "script"))

from ag import build_service_reachability  # noqa: E402
from mitigate import (  # noqa: E402
    apply_mitigations,
    budget_limits,
    build_path_catalogue,
    check_budget,
    evaluate_directly,
    exact_selection,
)


def load_net():
    return json.loads((ROOT / "network.json").read_text(encoding="utf-8"))


def test_assignment_budgets_are_derived_from_the_catalogue_total():
    assert budget_limits(load_net()) == {30: 74010.0, 60: 148020.0}


def test_patch_and_misconfiguration_controls_change_only_their_declared_targets():
    data = load_net()
    model, plan = apply_mitigations(data, ["M07", "M17"])
    h13 = next(host for host in model["network"]["hosts"] if host["id"] == "H13")
    h26 = next(host for host in model["network"]["hosts"] if host["id"] == "H26")

    assert h13["vulnerabilities"] == []
    assert h26["misconfigurations"] == []
    assert plan["selected_cost"] == 3500
    assert next(host for host in data["network"]["hosts"] if host["id"] == "H13")["vulnerabilities"]


def test_block_flow_uses_a_precise_overlay_and_removes_the_matching_reachability_tuple():
    data = load_net()
    model, _ = apply_mitigations(data, ["M10"])

    assert ("H01", "H20", 3306) in build_service_reachability(data)
    assert ("H01", "H20", 3306) not in build_service_reachability(model)
    assert len(model["network"]["firewall_rules"]) == len(data["network"]["firewall_rules"])


def test_mask_evaluation_matches_full_recomputation_and_m07_only_touches_g2():
    data = load_net()
    catalogue, _ = build_path_catalogue(data, max_depth=7)
    baseline = catalogue.evaluate([])
    masked = catalogue.evaluate(["M07"])
    direct = evaluate_directly(data, ["M07"], max_depth=7)

    assert masked.target_risk_per_goal == direct["target_risk_per_goal"]
    assert masked.residual_risk == direct["residual_risk"]
    assert masked.target_risk_per_goal["G2"] == 0.0
    assert masked.target_risk_per_goal["G1"] == baseline.target_risk_per_goal["G1"]
    assert masked.target_risk_per_goal["G3"] == baseline.target_risk_per_goal["G3"]
    assert masked.residual_risk < baseline.residual_risk


def test_edr_doubles_mtao_and_halves_risk_with_fixed_reference():
    data = load_net()
    catalogue, _ = build_path_catalogue(data, max_depth=7)
    baseline = evaluate_directly(data, [], max_depth=7)
    edr_only = evaluate_directly(data, ["M14"], max_depth=7)

    assert edr_only["surviving_paths"] == baseline["surviving_paths"]
    assert edr_only["fastest_path_mtao"] == baseline["fastest_path_mtao"] * 2
    masked = catalogue.evaluate(["M14"]).target_risk_per_goal
    for goal, risk in baseline["target_risk_per_goal"].items():
        assert abs(edr_only["target_risk_per_goal"][goal] - risk / 2) < 1e-3
        assert abs(masked[goal] - edr_only["target_risk_per_goal"][goal]) < 1e-3
    

def test_exact_thirty_percent_plan_eliminates_all_bounded_goal_paths_and_is_within_budget():
    data = load_net()
    catalogue, _ = build_path_catalogue(data, max_depth=7)
    baseline = catalogue.evaluate([])
    plan = exact_selection(data, catalogue, 30, baseline)
    budget = check_budget({"budget_limits": budget_limits(data), "selected_cost": plan["selected_cost"]}, 30)

    assert set(plan["selected_mitigations"]) == {"M07", "M09", "M17"}
    assert plan["surviving_paths"] == 0
    assert plan["residual_risk"] == 0.0
    assert budget["within_budget"]
