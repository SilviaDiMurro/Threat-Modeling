#!/usr/bin/env python3
"""Prepare and apply Task 5 mitigation plans to a copy of ``network.json``.

This module is intentionally independent from the attack-graph implementation.
It provides a single, tested representation of each selected mitigation and its
model changes. Once Task 4 is final, its evaluator can consume the returned
model and ``_mitigation_context`` to recompute paths and risk.

Usage:
    python3 script/mitigate.py network.json M07 M10 --budget 30
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from loader import load_json, validate_document

BUDGET_FRACTIONS = {30: 0.30, 60: 0.60}
CONTEXT_KEY = "_mitigation_context"


class MitigationError(ValueError):
    """Raised when a plan cannot be created from the supplied mitigation IDs."""


def budget_limits(data: Mapping[str, Any]) -> Dict[int, float]:
    """Return the two assignment budgets from the declared total cost."""
    total = data["total_mitigation_cost"]
    return {percentage: round(total * fraction, 2) for percentage, fraction in BUDGET_FRACTIONS.items()}


def mitigation_index(data: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Index mitigations by ID and reject malformed selections early."""
    index: Dict[str, Dict[str, Any]] = {}
    for mitigation in data["mitigations"]:
        mitigation_id = mitigation["id"]
        if mitigation_id in index:
            raise MitigationError("duplicate mitigation ID '{}'".format(mitigation_id))
        index[mitigation_id] = mitigation
    return index


def resolve_selection(data: Mapping[str, Any], mitigation_ids: Iterable[str]) -> List[Dict[str, Any]]:
    """Return selected mitigations in input order after validating identifiers."""
    requested = list(mitigation_ids)
    duplicates = sorted({item for item in requested if requested.count(item) > 1})
    if duplicates:
        raise MitigationError("duplicate mitigation selection: {}".format(", ".join(duplicates)))

    index = mitigation_index(data)
    unknown = [item for item in requested if item not in index]
    if unknown:
        raise MitigationError("unknown mitigation ID(s): {}".format(", ".join(unknown)))
    return [index[item] for item in requested]


def initial_context() -> Dict[str, Any]:
    """Return the overlay consumed later by the risk evaluator."""
    return {
        "applied_mitigations": [],
        "blocked_flows": [],
        "time_scaling": [],
        "detect_only": [],
    }


def remove_cve_targets(model: Dict[str, Any], targets: Sequence[Sequence[str]]) -> List[Dict[str, str]]:
    """Remove exactly the selected host--CVE instances from a copied model."""
    target_set = {(host_id, cve) for host_id, cve in targets}
    removed: List[Dict[str, str]] = []
    for host in model["network"]["hosts"]:
        before = host.get("vulnerabilities", [])
        retained = []
        for vulnerability in before:
            pair = (host["id"], vulnerability["cve"])
            if pair in target_set:
                removed.append({"host": host["id"], "cve": vulnerability["cve"]})
            else:
                retained.append(vulnerability)
        host["vulnerabilities"] = retained
    return removed


def remove_trust_targets(model: Dict[str, Any], trust_ids: Sequence[str]) -> List[str]:
    """Remove selected directed trust relations from a copied model."""
    selected = set(trust_ids)
    before = model["network"]["trust_relations"]
    model["network"]["trust_relations"] = [trust for trust in before if trust["id"] not in selected]
    return [trust["id"] for trust in before if trust["id"] in selected]


def remove_misconfiguration_targets(model: Dict[str, Any], misconfiguration_ids: Sequence[str]) -> List[Dict[str, str]]:
    """Remove selected host misconfigurations from a copied model."""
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
    """Apply selected mitigations to a deep copy and return model plus plan summary.

    ``block_flow`` and ``scale_time`` cannot be represented safely by deleting
    generic wildcard firewall rules. They are stored in an explicit overlay so
    the final Task 4 evaluator can apply them precisely to individual attack
    transitions without changing the original policy inventory.
    """
    selected = resolve_selection(data, mitigation_ids)
    model = copy.deepcopy(data)
    context = initial_context()
    effects: Dict[str, List[Any]] = {
        "patched_cves": [],
        "removed_trusts": [],
        "fixed_misconfigurations": [],
        "blocked_flows": [],
        "time_scaling": [],
        "detect_only": [],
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
            effects["fixed_misconfigurations"].extend(
                remove_misconfiguration_targets(model, mitigation.get("targets", []))
            )
        elif mitigation_type == "block_flow":
            for source, destination, port in mitigation.get("flows", []):
                entry = {
                    "mitigation": mitigation_id,
                    "source": source,
                    "destination": destination,
                    "port": port,
                }
                context["blocked_flows"].append(entry)
                effects["blocked_flows"].append(entry)
        elif mitigation_type == "scale_time":
            entry = {
                "mitigation": mitigation_id,
                "factor": mitigation["factor"],
                "scope": mitigation.get("scope", "all-hosts"),
            }
            context["time_scaling"].append(entry)
            effects["time_scaling"].append(entry)
        elif mitigation_type == "detect_only":
            context["detect_only"].append(mitigation_id)
            effects["detect_only"].append(mitigation_id)
        else:
            raise MitigationError("unsupported mitigation type '{}'".format(mitigation_type))

    model[CONTEXT_KEY] = context
    cost = round(sum(mitigation["cost"] for mitigation in selected), 2)
    summary = {
        "selected_mitigations": [mitigation["id"] for mitigation in selected],
        "selected_cost": cost,
        "total_mitigation_cost": data["total_mitigation_cost"],
        "budget_limits": budget_limits(data),
        "effects": effects,
        "risk_recomputed": False,
        "note": "Risk recomputation is intentionally delegated to the final corrected Task 4 evaluator.",
    }
    return model, summary


def check_budget(plan: Mapping[str, Any], percentage: int) -> Dict[str, Any]:
    """Return an explicit budget-compliance result for a prepared plan."""
    if percentage not in BUDGET_FRACTIONS:
        raise MitigationError("budget must be one of: {}".format(", ".join(map(str, sorted(BUDGET_FRACTIONS)))))
    limit = plan["budget_limits"][percentage]
    spent = plan["selected_cost"]
    return {
        "percentage": percentage,
        "limit": limit,
        "spent": spent,
        "remaining": round(limit - spent, 2),
        "within_budget": spent <= limit,
    }


def write_preview(model: Mapping[str, Any], plan: Mapping[str, Any], output_dir: Path) -> None:
    """Write a transparent pre-risk preview of the applied mitigation plan."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "mitigation_plan_preview.json").write_text(
        json.dumps(plan, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "mitigated_model_preview.json").write_text(
        json.dumps(model, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare a Task 5 mitigation plan before risk recomputation.")
    parser.add_argument("input", type=Path, help="path to a network JSON model")
    parser.add_argument("mitigations", nargs="+", help="one or more mitigation IDs, for example M07 M10")
    parser.add_argument("--budget", type=int, choices=sorted(BUDGET_FRACTIONS), help="optional budget percentage to check")
    parser.add_argument("--output-dir", type=Path, default=Path("output/mitigate"), help="directory for preview JSON files")
    args = parser.parse_args()

    try:
        data = load_json(args.input)
        report, _ = validate_document(data)
        if not report.valid:
            raise MitigationError("input validation failed: {}".format("; ".join(report.errors)))
        model, plan = apply_mitigations(data, args.mitigations)
        if args.budget is not None:
            plan["budget_check"] = check_budget(plan, args.budget)
        write_preview(model, plan, args.output_dir)
    except (ValueError, MitigationError) as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    print("Mitigation plan preview generated.")
    print("Selected: {}".format(", ".join(plan["selected_mitigations"])))
    print("Cost: EUR {:.2f}".format(plan["selected_cost"]))
    if args.budget is not None:
        status = plan["budget_check"]
        print("Budget {}%: EUR {:.2f}; within budget: {}".format(status["percentage"], status["limit"], status["within_budget"]))
    print("Risk was not recomputed: this preview awaits the corrected Task 4 evaluator.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
