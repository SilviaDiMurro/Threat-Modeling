# Threat-Modeling

This repository contains the work for the Security Governance HW3 on automated threat modelling and multi-step attacks.

Task 1 is complete: the project validates the network inventory, builds a system graph, produces the Level-1 DFD, and computes the reachability matrix.

Task 2 is complete: the project automatically enumerates feasible STRIDE threats per DFD element, filters out non-occurring threats, and exports the threat table and summary.

Task 3 is complete: the project maps CVEs and non-CVE misconfigurations through NVD, CAPEC, and ATT&CK Enterprise, tags mapped techniques with STRIDE, explicitly tracks unmapped entries, and generates the ATT&CK tactic heatmap.

Task 4 implements a state-based MultiGraph attack model. It evaluates bounded, host-acyclic and edge-distinct attack paths from the two attacker scenarios to G1, G2 and G3, then exports MTAO, likelihood, impact and risk rankings.

Task 5 applies the mitigation catalogue to copied models, recomputes residual paths and risk, and compares a greedy benefit/cost baseline with exhaustive exact selection for the 30% and 60% budgets.

## Requirements

python3 -m pip install -r requirements.txt

The Python dependencies are NetworkX, Matplotlib (used for the Task 3 heatmap and Task 4 graph) and pytest. On macOS, the Level-1 DFD script uses the built-in sips command to turn the SVG into a PNG.

## How to run it

Run these commands from the project root:


# Validate the input file.
python3 script/loader.py network.json

# Build the graph of zones, hosts, services, assets, flows and trust relations.
python3 script/model.py network.json

# Generate the detailed Level-1 DFD.
python3 script/generate_dfd.py network.json

# Build the ACL and service-aware reachability matrices.
python3 script/reachability.py network.json

# Enumerate feasible STRIDE threats per DFD element (Task 2).
python3 script/stride.py network.json

# Map CVEs and misconfigurations to CWE, CAPEC, ATT&CK, and STRIDE (Task 3).
python3 script/mapper.py network.json

# Build and score the state-based MultiGraph attack paths (Task 4).
python3 script/ag.py

# Select and evaluate mitigations under the 30% and 60% budgets (Task 5).
python3 script/mitigate.py network.json

# Run the complete pytest suite.
python3 -m pytest -q


## Main outputs

- output/inventory/ contains the validation report, the inventory summary and the system graph export.

- output/dfd/dfd_level_0.png is the manual high-level DFD.

- output/dfd/dfd_level_1.dot, .svg and .png are generated from the graph model.

- output/reachability/ contains the reachability results:

  - reachability_acl_matrix.csv: ports allowed by firewall rules or by the intra-zone assumption;

  - reachability_service_matrix.csv: only ports where the destination actually exposes a matching service;

  - reachability_acl_detail.csv: detailed rows with the matching firewall rule;

  - declared_data_flow_checks.json: check of the ten declared data flows;

  - reachability_matrix.json: complete machine-readable result.

- output/stride/ contains the Task 2 STRIDE threat elicitation results:

  - threat_table.csv: feasible threats per DFD element with STRIDE category, violated property, description, trust boundary crossed, severity and evidence;

  - threat_table.json: full machine-readable results including the logged non-feasible exclusions;

  - stride_summary.json: threat counts by STRIDE category, element type, severity and zone.

- output/mapper/ contains the Task 3 attack-library mapping results:

  - mapping_table.csv and mapping_table.json`: full per-host vulnerability and misconfiguration mapping (CVE -> CWE -> CAPEC -> ATT&CK -> Tactic plus STRIDE tags and explicit unmapped reasons);

  - cve_summary.csv: summary across the 22 unique CVEs and 2 misconfigurations (MC1, MC2);

  - mapper_summary.json: pinned library versions, hop-by-hop coverage counts, and ATT&CK v20.0 tactic counts;

  - attack_heatmap.png: ATT&CK Enterprise v20.0 tactic heatmap (Reconnaissance through Impact) by network-wide totals and zone.

- output/ag/ contains the Task 4 attack-path results:

  - attack_paths.csv and attack_paths.json: all enumerated paths in the declared bounded scope, including exact parallel-edge choices, MTAO, likelihood, impact and risk;

  - ag_summary.json: graph size, 266 port-level reachability tuples, explicit path scope, per-goal path counts and maximum target risk;

  - attack_graph.png: state-based MultiGraph visualisation with the three highest-risk paths highlighted.

- output/mitigate/ contains the Task 5 mitigation-selection results:
  - mitigation_summary.json: baseline risk, both budget limits, selected controls, effects, residual path/risk results, critical remaining transitions and exact-search verification;
  - plan_comparison.csv: compact greedy-versus-exact comparison for the 30% and 60% budgets;
  - candidate_effects.csv: independently recomputed effect of every individual mitigation

## Modelling choices

The DFD uses solid blue arrows for declared data flows and dashed purple arrows for trust relations. Firewall rules are not drawn as data flows because they describe what is allowed by policy, not necessarily what the application actually does.

The reachability matrix is directional. It uses an internet pseudo-endpoint because the firewall rules refer to the Internet zone even though there is no Internet host in the inventory. This makes it possible to represent inbound and outbound firewall policy without inventing a host.

The main assumptions are in assumptions.md. The choice and justification of G1, G2 and G3 are in security_goals.md. The Task 5 methodology and result interpretation are documented in mitigation_selection.md.

For Task 2, threat elicitation follows STRIDE-per-element filtered by real network feasibility: threats that cannot occur in the network (such as exploits on unreachable hosts, remote attacks on local port 0 services, CVE exploits on fully patched hosts, passive sniffing on HTTPS flows, and active SSH threats on unresolved backup flows F5–F7) are excluded and logged.

For Task 3, vulnerability-to-attack mapping follows the strict cross-reference chain CVE -> CWE (NVD API v2.0) -> CAPEC (v3.9, 2023-01-24) -> ATT&CK Technique -> Tactic (Enterprise v20.0, 15 tactics) using locally cached libraries in data/libraries/. Unmapped CVEs are explicitly retained with their failure stage and reason rather than dropped, while non-CVE misconfigurations (MC1, MC2) are mapped directly via CAPEC.

For Task 4, nodes are (host, privilege) states and parallel edges are CVE exploits, misconfigurations or declared trust actions. The model follows Task 1 Assumption A8: trust relations are credential/authorisation actions and therefore do not require a second service-reachability check. Remote footholds are capability-aware: information-disclosure issues do not create a shell, while remote code execution is bounded by the service account unless a documented vulnerability-specific override applies. Results enumerate edge-distinct, host-acyclic paths of at most seven transitions; this scalability boundary is recorded in ag_summary.json and is not presented as an unbounded path count.

For Task 5, patch, trust-removal and misconfiguration controls remove only their declared transitions. Flow blocks are applied as a non-destructive source--destination--port overlay, EDR scales MTAO, and IDS remains detect-only. The optimisation objective gives G1, G2 and G3 equal weight and minimises the sum of their residual target risks, then the largest target risk, cost and mitigation IDs. Exact selection examines every affordable subset and independently rebuilds the selected models through the Task 4 evaluator.