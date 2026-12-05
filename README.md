# Threat-Modeling

This repository contains the work for the Security Governance HW3 on automated threat modelling and multi-step attacks.

Task 1 is complete: the project validates the network inventory, builds a system graph, produces the Level-1 DFD, and computes the reachability matrix.

Task 2 is complete: the project automatically enumerates feasible STRIDE threats per DFD element, filters out non-occurring threats, and exports the threat table and summary.

Task 3 is complete: the project maps CVEs and non-CVE misconfigurations through NVD, CAPEC, and ATT&CK Enterprise, tags mapped techniques with STRIDE, explicitly tracks unmapped entries, and generates the ATT&CK tactic heatmap.


## Requirements

```bash
python3 -m pip install -r requirements.txt
```

The Python dependencies are NetworkX and Matplotlib (used for the Task 3 ATT&CK tactic heatmap). On macOS, the Level-1 DFD script uses the built-in `sips` command to turn the SVG into a PNG.

## How to run it

Run these commands from the project root:

```bash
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

# Run the tests.
python3 -m unittest discover -s test -v
```

## Main outputs

- `output/inventory/` contains the validation report, the inventory summary and the system graph export.
- `output/dfd/dfd_level_0.png` is the manual high-level DFD.
- `output/dfd/dfd_level_1.dot`, `.svg` and `.png` are generated from the graph model.
- `output/reachability/` contains the reachability results:
  - `reachability_acl_matrix.csv`: ports allowed by firewall rules or by the intra-zone assumption;
  - `reachability_service_matrix.csv`: only ports where the destination actually exposes a matching service;
  - `reachability_acl_detail.csv`: detailed rows with the matching firewall rule;
  - `declared_data_flow_checks.json`: check of the ten declared data flows;
  - `reachability_matrix.json`: complete machine-readable result.
- `output/stride/` contains the Task 2 STRIDE threat elicitation results:
  - `threat_table.csv`: feasible threats per DFD element with STRIDE category, violated property, description, trust boundary crossed, severity and evidence;
  - `threat_table.json`: full machine-readable results including the logged non-feasible exclusions;
  - `stride_summary.json`: threat counts by STRIDE category, element type, severity and zone.
- `output/mapper/` contains the Task 3 attack-library mapping results:
  - `mapping_table.csv` and `mapping_table.json`: full per-host vulnerability and misconfiguration mapping (`CVE -> CWE -> CAPEC -> ATT&CK -> Tactic` plus STRIDE tags and explicit unmapped reasons);
  - `cve_summary.csv`: summary across the 22 unique CVEs and 2 misconfigurations (`MC1`, `MC2`);
  - `mapper_summary.json`: pinned library versions, hop-by-hop coverage counts, and ATT&CK v20.0 tactic counts;
  - `attack_heatmap.png`: ATT&CK Enterprise v20.0 tactic heatmap (Reconnaissance through Impact) by network-wide totals and zone.

## Modelling choices

The DFD uses solid blue arrows for declared data flows and dashed purple arrows for trust relations. Firewall rules are not drawn as data flows because they describe what is allowed by policy, not necessarily what the application actually does.

The reachability matrix is directional. It uses an `internet` pseudo-endpoint because the firewall rules refer to the Internet zone even though there is no Internet host in the inventory. This makes it possible to represent inbound and outbound firewall policy without inventing a host.

The main assumptions are in `assumptions.md`. The choice and justification of G1, G2 and G3 are in `security_goals.md`.

For Task 2, threat elicitation follows STRIDE-per-element filtered by real network feasibility: threats that cannot occur in the network (such as exploits on unreachable hosts, remote attacks on local `port 0` services, CVE exploits on fully patched hosts, passive sniffing on HTTPS flows, and active SSH threats on unresolved backup flows `F5`–`F7`) are excluded and logged.

For Task 3, vulnerability-to-attack mapping follows the strict cross-reference chain CVE -> CWE (NVD API v2.0) -> CAPEC (v3.9, 2023-01-24) -> ATT&CK Technique -> Tactic (Enterprise v20.0, 15 tactics) using locally cached libraries in data/libraries/. Unmapped CVEs are explicitly retained with their failure stage and reason rather than dropped, while non-CVE misconfigurations (MC1, MC2) are mapped directly via CAPEC.