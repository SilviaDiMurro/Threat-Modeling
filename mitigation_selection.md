# Task 5 — Mitigation Selection

Task 5 evaluates the mitigation catalogue against the corrected Task 4 state-based MultiGraph. A selected mitigation is applied to a copy of `network.json`; the attack graph and the bounded attack-path set are then recomputed. The original network model is never overwritten.

## Objective and budgets

The three approved security goals have equal weight. The optimisation objective is, in order:

1. minimise the sum of residual target risks for G1, G2 and G3;
2. minimise the largest residual target risk;
3. minimise cost; and
4. use mitigation IDs only as a deterministic final tie-break.

The catalogue totals €246,700. The assignment budgets are therefore €74,010 (30%) and €148,020 (60%).

The baseline contains 21,408 edge-distinct, host-acyclic paths of at most seven transitions. Its target risks are 2.5315 for G1, 10.8730 for G2 and 2.4171 for G3, for a residual-risk sum of 15.8216.

## Mitigation semantics

- `patch` removes only the declared host--CVE instances.
- `remove_trust` removes only the listed directed trust actions.
- `fix_misconfig` removes only the declared misconfiguration.
- `block_flow` is a non-destructive source--destination--port overlay over the service-aware reachability relation.
- `scale_time` multiplies attack time; M14 doubles MTAO.
- `detect_only` does not change path feasibility or risk.

The analysis uses the same likelihood rule as Task 4. It is relative to the fastest surviving path. Therefore M14 doubles all MTAO values but does not change relative likelihood or risk when deployed uniformly on all hosts. M18 is intentionally not selected because it is detect-only.

## Greedy and exact comparison

The greedy baseline selects the largest immediate residual-risk reduction per euro. Exact selection examines every affordable subset: 39,000 subsets under the 30% budget and 182,771 under the 60% budget. Every selected solution is independently rebuilt and rescored through the Task 4 evaluator after the fast exact search.

| Budget | Method | Selected mitigations | Cost | Surviving paths | Residual risk |
|---|---|---|---:|---:|---:|
| 30% | Greedy | M17, M07, M09 | €18,500 | 0 | 0.0000 |
| 30% | Exact | M07, M09, M17 | €18,500 | 0 | 0.0000 |
| 60% | Greedy | M17, M07, M09 | €18,500 | 0 | 0.0000 |
| 60% | Exact | M07, M09, M17 | €18,500 | 0 | 0.0000 |

The two methods choose the same set; the different order is only the greedy selection order versus the exact search's canonical ID order. Since the selected set eliminates every path in the declared Task 4 scope, the exact result proves that the additional 30% budget does not improve residual risk for this model.

The selected measures are:

- **M07** (€3,000): patches Zerologon on H13 and removes the dominant direct route to G2.
- **M09** (€15,000): patches the MySQL authentication bypass and Dirty COW on H20, removing the routes that establish `root@H20` for G1.
- **M17** (€500): fixes MC2 on H26, removing the shortest foothold that enables the T1--T3 path to G3.

The remaining budget is €55,510 under the 30% budget and €129,520 under the 60% budget.

## Critical transitions and interpretation

Before mitigation, the transition that appears in the largest number of bounded paths is `CVE-2020-1472`, present in 18,677 paths. It is followed by `CVE-2019-11510` (11,573), `CVE-2019-0708` (11,400), `CVE-2017-0144` (11,014), and `CVE-2017-5638` (10,981). This confirms that M07 is structurally important even though path frequency alone is not used as the optimisation objective.

A single patch of Zerologon removes the fastest path in the baseline. Because Task 4 likelihood is normalised to the fastest *surviving* path, the relative risk of the remaining paths can increase after M07 alone; this is correctly recomputed rather than hidden. M07 is nevertheless part of the exact solution because, together with M09 and M17, it makes all three goals unreachable within the declared path scope.

The conclusions apply to edge-distinct, host-acyclic paths of at most seven transitions, as explicitly recorded in `output/ag/ag_summary.json` and `output/mitigate/mitigation_summary.json`.

## Reproduction

From the repository root:

```bash
python3 -m pip install -r requirements.txt
python3 script/ag.py
python3 script/mitigate.py network.json
python3 -m pytest -q
```

Task 5 results are written to `output/mitigate/mitigation_summary.json`, `plan_comparison.csv`, and `candidate_effects.csv`.
