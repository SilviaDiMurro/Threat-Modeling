#!/usr/bin/env python3
"""Task 5: mitigation selection over the Task 4 state-based MultiGraph.

The module applies catalogue mitigations to a copied model, recomputes attack
paths and risk, compares a greedy benefit/cost baseline with exhaustive exact
selection under the 30% and 60% budgets, and writes machine-readable results.

Risk objective
--------------
The three approved security goals have equal weight.  A plan is therefore
ranked lexicographically by:

1. minimum sum of the three residual target risks;
2. minimum largest residual target risk;
3. minimum cost; and
4. lexicographic mitigation IDs (deterministic final tie-break).

The exact search evaluates every affordable subset.  It uses bit masks derived
from the complete bounded Task 4 path set for speed, then independently
recomputes the selected plans through ``ag.py`` as a correctness check.
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import networkx as nx

from ag import build_attack_graph, build_service_reachability, enumerate_and_score_paths, selector_matches
from loader import load_json, validate_document

BUDGET_FRACTIONS = {30: 0.30, 60: 0.60}
CONTEXT_KEY = "_mitigation_context"
GOAL_IDS = ("G1", "G2", "G3")


class MitigationError(ValueError):
    """Raised when a mitigation plan cannot be prepared or evaluated."""


def popcount(value: int) -> int:
    """Count bits on both Python 3.9 and newer interpreters."""
    return bin(value).count("1")


@dataclass(frozen=True)
class FastEvaluation:
    """Risk and path totals obtained from the precomputed path catalogue."""

    removed_mask: int
    surviving_mask: int
    paths_per_goal: Dict[str, int]
    target_risk_per_goal: Dict[str, float]

    @property
    def total_paths(self) -> int:
        return popcount(self.surviving_mask)

    @property
    def residual_risk(self) -> float:
        return round(sum(self.target_risk_per_goal.values()), 4)

    @property
    def max_target_risk(self) -> float:
        return max(self.target_risk_per_goal.values(), default=0.0)


@dataclass
class PathCatalogue:
    """Bit-mask index of all paths in the declared Task 4 analysis scope."""

    paths: List[Dict[str, Any]]
    all_mask: int
    goal_masks: Dict[str, int]
    mtao_ranking: List[Tuple[float, int]]
    impact_rate_rankings: Dict[str, List[Tuple[float, int]]]
    removal_masks: Dict[str, int]
    transition_masks: Dict[str, int]
    time_scale_factors: Dict[str, float]

    def evaluate(self, selected_ids: Iterable[str], include_counts: bool = True) -> FastEvaluation:
        removed = 0
        for mitigation_id in selected_ids:
            removed |= self.removal_masks[mitigation_id]
        surviving = self.all_mask & ~removed
        counts = {goal: popcount(surviving & self.goal_masks[goal]) for goal in GOAL_IDS} if include_counts else {}
        time_scale = 1.0
        for mitigation_id in selected_ids:
            time_scale *= self.time_scale_factors.get(mitigation_id, 1.0)
        risks: Dict[str, float] = {}
        for goal in GOAL_IDS:
            risks[goal] = 0.0
            for impact_rate, mask in self.impact_rate_rankings[goal]:
                if surviving & mask:
                    # Task 4 formula with fixed reference MTAO_min = 1.0:
                    # risk = impact / (MTAO * EDR time factor).
                    risks[goal] = round(impact_rate / time_scale, 4)
                    break
        return FastEvaluation(removed, surviving, counts, risks)


def budget_limits(data: Mapping[str, Any]) -> Dict[int, float]:
    """Return the two assignment budgets from the declared total catalogue cost."""
    return {percentage: round(data["total_mitigation_cost"] * fraction, 2) for percentage, fraction in BUDGET_FRACTIONS.items()}


def mitigation_index(data: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Index mitigations by ID and reject duplicate catalogue entries."""
    index: Dict[str, Dict[str, Any]] = {}
    for mitigation in data["mitigations"]:
        mitigation_id = mitigation["id"]
        if mitigation_id in index:
            raise MitigationError("duplicate mitigation ID '{}'".format(mitigation_id))
        index[mitigation_id] = mitigation
    return index


def resolve_selection(data: Mapping[str, Any], mitigation_ids: Iterable[str]) -> List[Dict[str, Any]]:
    """Return selected catalogue entries, preserving caller order."""
    selected_ids = list(mitigation_ids)
    duplicates = sorted({mitigation_id for mitigation_id in selected_ids if selected_ids.count(mitigation_id) > 1})
    if duplicates:
        raise MitigationError("duplicate mitigation selection: {}".format(", ".join(duplicates)))
    index = mitigation_index(data)
    unknown = [mitigation_id for mitigation_id in selected_ids if mitigation_id not in index]
    if unknown:
        raise MitigationError("unknown mitigation ID(s): {}".format(", ".join(unknown)))
    return [index[mitigation_id] for mitigation_id in selected_ids]


def initial_context() -> Dict[str, Any]:
    """Return the non-destructive overlay interpreted by Task 4."""
    return {"applied_mitigations": [], "blocked_flows": [], "time_scaling": [], "detect_only": []}


def remove_cve_targets(model: Dict[str, Any], targets: Sequence[Sequence[str]]) -> List[Dict[str, str]]:
    """Patch exactly the declared host--CVE instances in a copied model."""
    target_set = {(host_id, cve) for host_id, cve in targets}
    removed: List[Dict[str, str]] = []
    for host in model["network"]["hosts"]:
        retained = []
        for vulnerability in host.get("vulnerabilities", []):
            if (host["id"], vulnerability["cve"]) in target_set:
                removed.append({"host": host["id"], "cve": vulnerability["cve"]})
            else:
                retained.append(vulnerability)
        host["vulnerabilities"] = retained
    return removed


def remove_trust_targets(model: Dict[str, Any], trust_ids: Sequence[str]) -> List[str]:
    """Remove selected directed trust actions from a copied model."""
    selected = set(trust_ids)
    before = model["network"]["trust_relations"]
    model["network"]["trust_relations"] = [trust for trust in before if trust["id"] not in selected]
    return [trust["id"] for trust in before if trust["id"] in selected]


def remove_misconfiguration_targets(model: Dict[str, Any], misconfiguration_ids: Sequence[str]) -> List[Dict[str, str]]:
    """Fix selected host misconfigurations in a copied model."""
    selected = set(misconfiguration_ids)
    removed: List[Dict[str, str]] = []
    for host in model["network"]["hosts"]:
        retained = []
        for misconfiguration in host.get("misconfigurations", []):
            if misconfiguration["id"] in selected:
                removed.append({"host": host["id"], "misconfiguration": misconfiguration["id"]})
            else:
                retained.append(misconfiguration)
        host["misconfigurations"] = retained
    return removed


def apply_mitigations(data: Mapping[str, Any], mitigation_ids: Iterable[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Apply a mitigation subset to a deep copy and return model plus plan metadata."""
    selected = resolve_selection(data, mitigation_ids)
    model = copy.deepcopy(data)
    context = initial_context()
    effects: Dict[str, List[Any]] = {
        "patched_cves": [], "removed_trusts": [], "fixed_misconfigurations": [],
        "blocked_flows": [], "time_scaling": [], "detect_only": [],
    }

    for mitigation in selected:
        mitigation_id = mitigation["id"]
        mitigation_type = mitigation["type"]
        context["applied_mitigations"].append(mitigation_id)
        if mitigation_type == "patch":
            effects["patched_cves"].extend(remove_cve_targets(model, mitigation.get("targets", [])))
        elif mitigation_type == "remove_trust":
            effects["removed_trusts"].extend(remove_trust_targets(model, mitigation.get("trusts", [])))
        elif mitigation_type == "fix_misconfig":
            effects["fixed_misconfigurations"].extend(remove_misconfiguration_targets(model, mitigation.get("targets", [])))
        elif mitigation_type == "block_flow":
            for source, destination, port in mitigation.get("flows", []):
                entry = {"mitigation": mitigation_id, "source": source, "destination": destination, "port": port}
                context["blocked_flows"].append(entry)
                effects["blocked_flows"].append(entry)
        elif mitigation_type == "scale_time":
            entry = {"mitigation": mitigation_id, "factor": mitigation["factor"], "scope": mitigation.get("scope", "all-hosts")}
            context["time_scaling"].append(entry)
            effects["time_scaling"].append(entry)
        elif mitigation_type == "detect_only":
            context["detect_only"].append(mitigation_id)
            effects["detect_only"].append(mitigation_id)
        else:
            raise MitigationError("unsupported mitigation type '{}'".format(mitigation_type))

    model[CONTEXT_KEY] = context
    cost = round(sum(mitigation["cost"] for mitigation in selected), 2)
    return model, {
        "selected_mitigations": [mitigation["id"] for mitigation in selected],
        "selected_cost": cost,
        "total_mitigation_cost": data["total_mitigation_cost"],
        "budget_limits": budget_limits(data),
        "effects": effects,
    }


def check_budget(plan: Mapping[str, Any], percentage: int) -> Dict[str, Any]:
    """Return a transparent budget-compliance result for a plan."""
    if percentage not in BUDGET_FRACTIONS:
        raise MitigationError("budget must be one of: {}".format(", ".join(map(str, sorted(BUDGET_FRACTIONS)))))
    limit = plan["budget_limits"][percentage]
    spent = plan["selected_cost"]
    return {"percentage": percentage, "limit": limit, "spent": spent, "remaining": round(limit - spent, 2), "within_budget": spent <= limit}


def edge_is_removed_by_mitigation(
    mitigation: Mapping[str, Any], source: Tuple[str, str], destination: Tuple[str, str], edge: Mapping[str, Any], hosts: Mapping[str, Mapping[str, Any]]
) -> bool:
    """Return whether one mitigation makes one concrete MultiGraph edge infeasible."""
    mitigation_type = mitigation["type"]
    if mitigation_type == "patch":
        return edge["step_type"].startswith("cve_") and (destination[0], edge["transition_id"]) in {tuple(target) for target in mitigation.get("targets", [])}
    if mitigation_type == "remove_trust":
        return edge["step_type"] == "trust" and edge["transition_id"] in set(mitigation.get("trusts", []))
    if mitigation_type == "fix_misconfig":
        return edge["step_type"] == "misconfiguration" and edge["transition_id"] in set(mitigation.get("targets", []))
    if mitigation_type == "block_flow":
        if edge["step_type"] not in {"cve_remote", "misconfiguration"} or edge.get("port") is None:
            return False
        return any(
            port == edge["port"]
            and selector_matches(block_source, source[0], hosts)
            and selector_matches(block_destination, destination[0], hosts)
            for block_source, block_destination, port in mitigation.get("flows", [])
        )
    # EDR modifies time, not path feasibility. IDS is explicitly detect-only.
    return False


def build_path_catalogue(data: Mapping[str, Any], max_depth: int) -> Tuple[PathCatalogue, nx.MultiDiGraph]:
    """Build exact removal masks for all baseline Task 4 paths in scope."""
    graph = build_attack_graph(data)
    paths = enumerate_and_score_paths(graph, data, max_depth=max_depth)
    index = mitigation_index(data)
    hosts = {host["id"]: host for host in data["network"]["hosts"]}
    goal_masks = {goal: 0 for goal in GOAL_IDS}
    transition_masks: Dict[str, int] = {}
    removal_masks = {mitigation_id: 0 for mitigation_id in index}

    for path_index, path in enumerate(paths):
        bit = 1 << path_index
        goal_masks[path["goal"]] |= bit
        concrete_edges = [
            (source, destination, graph[source][destination][edge_key])
            for source, destination, edge_key in zip(path["nodes"], path["nodes"][1:], path["edge_keys"])
        ]
        for _, _, edge in concrete_edges:
            transition_masks[edge["transition_id"]] = transition_masks.get(edge["transition_id"], 0) | bit
        for mitigation_id, mitigation in index.items():
            if any(edge_is_removed_by_mitigation(mitigation, source, destination, edge, hosts) for source, destination, edge in concrete_edges):
                removal_masks[mitigation_id] |= bit

    mtao_groups: Dict[float, int] = {}
    impact_rate_rankings: Dict[str, List[Tuple[float, int]]] = {}
    for path_index, path in enumerate(paths):
        mtao_groups[path["mtao"]] = mtao_groups.get(path["mtao"], 0) | (1 << path_index)
    for goal in GOAL_IDS:
        grouped: Dict[float, int] = {}
        for path_index, path in enumerate(paths):
            if path["goal"] == goal:
                impact_rate = path["impact"] / path["mtao"]
                grouped[impact_rate] = grouped.get(impact_rate, 0) | (1 << path_index)
        impact_rate_rankings[goal] = sorted(grouped.items(), key=lambda pair: pair[0], reverse=True)

    return PathCatalogue(
        paths, (1 << len(paths)) - 1, goal_masks,
        sorted(mtao_groups.items(), key=lambda pair: pair[0]), impact_rate_rankings,
        removal_masks, transition_masks,
        {mid: float(m["factor"]) for mid, m in index.items() if m["type"] == "scale_time"},
    ), graph


def plan_record(selected_ids: Sequence[str], plan: Mapping[str, Any], evaluation: FastEvaluation, baseline: FastEvaluation) -> Dict[str, Any]:
    """Create a JSON-safe result record shared by greedy and exact search."""
    reduction = round(baseline.residual_risk - evaluation.residual_risk, 4)
    return {
        "selected_mitigations": list(selected_ids),
        "selected_cost": plan["selected_cost"],
        "remaining_budget": {str(level): round(limit - plan["selected_cost"], 2) for level, limit in plan["budget_limits"].items()},
        "surviving_paths": evaluation.total_paths,
        "paths_per_goal": evaluation.paths_per_goal,
        "target_risk_per_goal": evaluation.target_risk_per_goal,
        "residual_risk": evaluation.residual_risk,
        "risk_reduction": reduction,
        "risk_reduction_percent": round(100.0 * reduction / baseline.residual_risk, 2) if baseline.residual_risk else 0.0,
        "max_target_risk": evaluation.max_target_risk,
        "effects": plan["effects"],
    }


def objective_key(record: Mapping[str, Any]) -> Tuple[float, float, float, Tuple[str, ...]]:
    """The documented deterministic objective for mitigation selection."""
    return (
        record["residual_risk"],
        record["max_target_risk"],
        record["selected_cost"],
        tuple(record["selected_mitigations"]),
    )


def greedy_selection(data: Mapping[str, Any], catalogue: PathCatalogue, budget: int, baseline: FastEvaluation) -> Dict[str, Any]:
    """Select by the largest immediate residual-risk reduction per euro."""
    index = mitigation_index(data)
    limit = budget_limits(data)[budget]
    selected: List[str] = []
    current = baseline
    cost = 0.0
    steps: List[Dict[str, Any]] = []

    while True:
        candidates = []
        for mitigation_id in sorted(index):
            if mitigation_id in selected or cost + index[mitigation_id]["cost"] > limit:
                continue
            trial_ids = selected + [mitigation_id]
            trial = catalogue.evaluate(trial_ids)
            reduction = round(current.residual_risk - trial.residual_risk, 4)
            if reduction <= 0:
                continue
            ratio = reduction / index[mitigation_id]["cost"]
            candidates.append((-ratio, -reduction, index[mitigation_id]["cost"], mitigation_id, trial))
        if not candidates:
            break
        _, negative_reduction, _, mitigation_id, current = min(candidates)
        selected.append(mitigation_id)
        cost += index[mitigation_id]["cost"]
        steps.append({
            "mitigation": mitigation_id,
            "marginal_risk_reduction": round(-negative_reduction, 4),
            "cost": index[mitigation_id]["cost"],
            "risk_reduction_per_euro": round((-negative_reduction) / index[mitigation_id]["cost"], 8),
        })

    _, plan = apply_mitigations(data, selected)
    record = plan_record(selected, plan, current, baseline)
    record["method"] = "greedy"
    record["budget_percentage"] = budget
    record["budget_limit"] = limit
    record["selection_steps"] = steps
    return record


def exact_selection(data: Mapping[str, Any], catalogue: PathCatalogue, budget: int, baseline: FastEvaluation) -> Dict[str, Any]:
    """Exhaustively evaluate every affordable subset under one budget.

    The recursion deliberately uses only integer path masks and numeric
    objective values. A deep-copied mitigated model is built once, for the
    winning subset, rather than once for every candidate.
    """
    index = mitigation_index(data)
    candidates = sorted(index)
    limit = budget_limits(data)[budget]
    best_ids: List[str] = []
    best_evaluation = baseline
    best_key = (baseline.residual_risk, baseline.max_target_risk, 0.0, tuple())
    evaluated_subsets = 0

    def search(start: int, chosen: List[str], spent: float) -> None:
        nonlocal best_ids, best_evaluation, best_key, evaluated_subsets
        evaluation = catalogue.evaluate(chosen, include_counts=False)
        candidate_key = (evaluation.residual_risk, evaluation.max_target_risk, spent, tuple(chosen))
        evaluated_subsets += 1
        if candidate_key < best_key:
            best_ids, best_evaluation, best_key = list(chosen), evaluation, candidate_key
        for position in range(start, len(candidates)):
            mitigation_id = candidates[position]
            next_spent = spent + index[mitigation_id]["cost"]
            if next_spent <= limit:
                search(position + 1, chosen + [mitigation_id], next_spent)

    search(0, [], 0.0)
    # Obtain path counts only once, for the winning subset.
    best_evaluation = catalogue.evaluate(best_ids, include_counts=True)
    _, best_plan = apply_mitigations(data, best_ids)
    best_record = plan_record(best_ids, best_plan, best_evaluation, baseline)
    best_record["method"] = "exact"
    best_record["budget_percentage"] = budget
    best_record["budget_limit"] = limit
    best_record["evaluated_subsets"] = evaluated_subsets
    return best_record


def evaluate_directly(data: Mapping[str, Any], mitigation_ids: Sequence[str], max_depth: int) -> Dict[str, Any]:
    """Independently rebuild the graph and paths to verify a selected plan."""
    model, plan = apply_mitigations(data, mitigation_ids)
    graph = build_attack_graph(model)
    paths = enumerate_and_score_paths(graph, model, max_depth=max_depth)
    risks = {goal: max((path["risk"] for path in paths if path["goal"] == goal), default=0.0) for goal in GOAL_IDS}
    counts = Counter(path["goal"] for path in paths)
    return {
        "selected_mitigations": list(mitigation_ids),
        "selected_cost": plan["selected_cost"],
        "surviving_paths": len(paths),
        "paths_per_goal": {goal: counts[goal] for goal in GOAL_IDS},
        "target_risk_per_goal": risks,
        "residual_risk": round(sum(risks.values()), 4),
        "fastest_path_mtao": min((path["mtao"] for path in paths), default=None),
    }


def critical_transitions(catalogue: PathCatalogue, evaluation: FastEvaluation, limit: int = 10) -> List[Dict[str, Any]]:
    """Return remaining transitions ranked by the number of surviving paths they break."""
    rows = []
    for transition_id, mask in catalogue.transition_masks.items():
        count = popcount(mask & evaluation.surviving_mask)
        if count:
            rows.append({"transition_id": transition_id, "surviving_paths_broken_if_removed": count})
    return sorted(rows, key=lambda row: (-row["surviving_paths_broken_if_removed"], row["transition_id"]))[:limit]


def candidate_effects(data: Mapping[str, Any], catalogue: PathCatalogue, baseline: FastEvaluation, max_depth: int) -> List[Dict[str, Any]]:
    """Evaluate each single mitigation by full graph recomputation for auditability."""
    rows = []
    for mitigation_id, mitigation in sorted(mitigation_index(data).items()):
        direct = evaluate_directly(data, [mitigation_id], max_depth)
        rows.append({
            "mitigation": mitigation_id,
            "name": mitigation["name"],
            "type": mitigation["type"],
            "cost": mitigation["cost"],
            "surviving_paths": direct["surviving_paths"],
            "residual_risk": direct["residual_risk"],
            "risk_reduction": round(baseline.residual_risk - direct["residual_risk"], 4),
            "risk_reduction_per_euro": round((baseline.residual_risk - direct["residual_risk"]) / mitigation["cost"], 8),
            "fastest_path_mtao": direct["fastest_path_mtao"],
            "target_risk_per_goal": direct["target_risk_per_goal"],
        })
    return rows


def values_match(masked: Any, recomputed: Any, tolerance: float = 1e-3) -> bool:
    """Compare results, allowing 4-decimal rounding differences on risk values."""
    if isinstance(masked, Mapping) and isinstance(recomputed, Mapping):
        return masked.keys() == recomputed.keys() and all(values_match(masked[k], recomputed[k], tolerance) for k in masked)
    if isinstance(masked, float) or isinstance(recomputed, float):
        return abs(masked - recomputed) <= tolerance
    return masked == recomputed


def verify_record(data: Mapping[str, Any], record: Dict[str, Any], max_depth: int) -> None:
    """Assert the mask-based result equals an independent graph recomputation."""
    direct = evaluate_directly(data, record["selected_mitigations"], max_depth)
    fields = ("surviving_paths", "paths_per_goal", "target_risk_per_goal", "residual_risk")
    mismatches = {field: {"masked": record[field], "recomputed": direct[field]} for field in fields if not values_match(record[field], direct[field])}
    if mismatches:
        raise MitigationError("mask evaluation disagrees with graph recomputation: {}".format(mismatches))
    record["independent_recomputation_verified"] = True
    record["fastest_path_mtao"] = direct["fastest_path_mtao"]


def write_results(output_dir: Path, result: Mapping[str, Any], candidates: Sequence[Mapping[str, Any]]) -> None:
    """Write all Task 5 artifacts in JSON and concise CSV form."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "mitigation_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    fields = ["budget_percentage", "method", "selected_mitigations", "selected_cost", "surviving_paths", "residual_risk", "risk_reduction", "risk_reduction_percent", "max_target_risk", "G1_risk", "G2_risk", "G3_risk"]
    with (output_dir / "plan_comparison.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for budget in sorted(result["budgets"], key=int):
            for method in ("greedy", "exact"):
                plan = result["budgets"][budget][method]
                writer.writerow({
                    "budget_percentage": budget,
                    "method": method,
                    "selected_mitigations": " | ".join(plan["selected_mitigations"]),
                    "selected_cost": plan["selected_cost"],
                    "surviving_paths": plan["surviving_paths"],
                    "residual_risk": plan["residual_risk"],
                    "risk_reduction": plan["risk_reduction"],
                    "risk_reduction_percent": plan["risk_reduction_percent"],
                    "max_target_risk": plan["max_target_risk"],
                    "G1_risk": plan["target_risk_per_goal"]["G1"],
                    "G2_risk": plan["target_risk_per_goal"]["G2"],
                    "G3_risk": plan["target_risk_per_goal"]["G3"],
                })
    candidate_fields = ["mitigation", "name", "type", "cost", "surviving_paths", "residual_risk", "risk_reduction", "risk_reduction_per_euro", "fastest_path_mtao", "G1_risk", "G2_risk", "G3_risk"]
    with (output_dir / "candidate_effects.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=candidate_fields, lineterminator="\n")
        writer.writeheader()
        for row in candidates:
            writer.writerow({
                "mitigation": row["mitigation"], "name": row["name"], "type": row["type"], "cost": row["cost"],
                "surviving_paths": row["surviving_paths"], "residual_risk": row["residual_risk"],
                "risk_reduction": row["risk_reduction"], "risk_reduction_per_euro": row["risk_reduction_per_euro"],
                "fastest_path_mtao": row["fastest_path_mtao"],
                "G1_risk": row["target_risk_per_goal"]["G1"], "G2_risk": row["target_risk_per_goal"]["G2"], "G3_risk": row["target_risk_per_goal"]["G3"],
            })


def run_mitigation_selection(network_path: str = "network.json", output_dir: str = "output/mitigate", max_depth: int = 7) -> Dict[str, Any]:
    """Run the complete Task 5 workflow for both assignment budgets."""
    data = load_json(Path(network_path))
    validation, _ = validate_document(data)
    if not validation.valid:
        raise MitigationError("input validation failed: {}".format("; ".join(validation.errors)))

    started = time.perf_counter()
    catalogue, graph = build_path_catalogue(data, max_depth)
    baseline = catalogue.evaluate([])
    _, baseline_plan = apply_mitigations(data, [])
    baseline_record = plan_record([], baseline_plan, baseline, baseline)
    baseline_record["fastest_path_mtao"] = min(path["mtao"] for path in catalogue.paths)
    baseline_record["critical_transitions"] = critical_transitions(catalogue, baseline)
    candidates = candidate_effects(data, catalogue, baseline, max_depth)

    result: Dict[str, Any] = {
        "model": "Task 5 mitigation selection over the Task 4 MultiGraph",
        "objective": "Minimise equal-weight sum of residual G1, G2 and G3 target risks; then minimise maximum target risk, cost, and mitigation IDs.",
        "path_scope": {"host_acyclic": True, "edge_distinct": True, "max_transitions": max_depth},
        "baseline": baseline_record,
        "budget_limits": {str(key): value for key, value in budget_limits(data).items()},
        "catalogue_size": len(mitigation_index(data)),
        "task4_graph": {"nodes": graph.number_of_nodes(), "edges": graph.number_of_edges(), "reachability_tuples": len(build_service_reachability(data))},
        "budgets": {},
        "notes": [
            "M18 is detect-only and therefore does not change path feasibility or the risk metric.",
            "M14 doubles every transition's mean time to attack. Because Task 4 likelihood is normalised by the fastest surviving path, uniform all-host time scaling leaves relative likelihood and risk unchanged while doubling MTAO.",
            "Exact search uses path-removal masks only for feasibility controls; selected plans are independently rebuilt and re-scored through Task 4 before results are written.",
        ],
    }

    for budget in sorted(BUDGET_FRACTIONS):
        greedy = greedy_selection(data, catalogue, budget, baseline)
        exact = exact_selection(data, catalogue, budget, baseline)
        verify_record(data, greedy, max_depth)
        verify_record(data, exact, max_depth)
        greedy["critical_remaining_transitions"] = critical_transitions(catalogue, catalogue.evaluate(greedy["selected_mitigations"]))
        exact["critical_remaining_transitions"] = critical_transitions(catalogue, catalogue.evaluate(exact["selected_mitigations"]))
        result["budgets"][str(budget)] = {"greedy": greedy, "exact": exact}

    result["computation_time_ms"] = round((time.perf_counter() - started) * 1000, 2)
    write_results(Path(output_dir), result, candidates)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run complete Task 5 mitigation selection.")
    parser.add_argument("network", nargs="?", default="network.json", help="path to the validated network JSON model")
    parser.add_argument("--output-dir", default="output/mitigate", help="directory for Task 5 JSON and CSV artifacts")
    parser.add_argument("--max-depth", type=int, default=7, help="Task 4 path bound (default: 7)")
    args = parser.parse_args()
    try:
        result = run_mitigation_selection(args.network, args.output_dir, args.max_depth)
    except (MitigationError, ValueError, OSError, KeyError) as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
