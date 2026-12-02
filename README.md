# Threat-Modeling

Automated threat modelling and multi-step attack graph analysis for Security Governance HW3.

## Task 1 — System model

The current Task 1 implementation validates the supplied inventory, constructs a typed system graph, and exports the automated Level-1 DFD.

### Requirements

```bash
python3 -m pip install -r requirements.txt
```

The Level-1 PNG renderer uses the macOS system utility `sips`; it is already available on the target workstation. The script always writes the portable DOT and SVG sources before rasterizing the PNG.

### Run

Run commands from the repository root:

```bash
# Validate network.json and export the validation report and inventory summary.
python3 script/loader.py network.json

# Build the typed NetworkX MultiDiGraph and export it as JSON.
python3 script/model.py network.json

# Generate the detailed, automated Level-1 DFD.
python3 script/generate_dfd.py network.json

# Generate directional ACL and service-aware reachability matrices.
python3 script/reachability.py network.json

# Run all sanity tests.
python3 -m unittest discover -s test -v
```

### Outputs

- `output/inventory/validation_report.json` — blocking validation errors and non-blocking semantic warnings.
- `output/inventory/network_summary.json` — inventory counts.
- `output/inventory/system_graph.json` and `system_graph_summary.json` — typed zones, hosts, services, data assets, external entities, business data flows, and directed trust relations.
- `output/dfd/dfd_level_0.png` — manually produced Level-0 DFD.
- `output/dfd/dfd_level_1.dot`, `.svg`, and `.png` — automated detailed Level-1 DFD.
- `output/reachability/reachability_matrix.json` — complete directional matrix with policy basis, matching firewall rules, and destination services.
- `output/reachability/reachability_acl_matrix.csv` — matrix of ACL-permitted ports.
- `output/reachability/reachability_service_matrix.csv` — matrix filtered to actually exposed destination services.
- `output/reachability/reachability_acl_detail.csv` — one permitted ACL tuple per row, including permitted ports for which the inventory lacks a service.
- `output/reachability/declared_data_flow_checks.json` — conformance of each declared business flow with both reachability views.

The Level-1 DFD represents the ten declared business data flows as solid blue arrows and the nine directed trust relations as dashed purple arrows. Firewall rules are intentionally not rendered as DFD flows: they are policy input for the reachability matrix. The matrix adds an `internet` pseudo-endpoint to represent Internet ingress and egress policy, is directional, does not create reverse paths from stateful replies, and keeps ACL reachability separate from service-aware reachability. See `assumptions.md` for the modelling assumptions, including default-deny inter-zone access and the SSH backup-flow inventory discrepancy.
