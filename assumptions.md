# Modelling assumptions — Task 1

This document records the assumptions used to translate `network.json` into the system model, data-flow diagrams, and reachability matrix. They are explicit so that later threat, attack-graph, and mitigation results remain reproducible.

## A1 — Default-deny inter-zone policy

Only the directed connections explicitly permitted by `network.firewall_rules` are allowed between zones. Every other new inter-zone connection is denied.

**Rationale.** The input supplies an allow-list of firewall rules but no catch-all rule. Interpreting unspecified traffic as allowed would eliminate segmentation and create attack paths unsupported by the configuration.

## A2 — Stateful firewall return traffic

Each allow rule authorizes the connection initiation in its stated direction. Reply traffic belonging to that established connection is assumed to be permitted, but it does not create an independent reverse-direction attack path.

**Rationale.** This represents normal stateful firewall behavior without treating server responses as a new attacker-initiated route.

## A3 — Intra-zone connectivity

Within the same zone, hosts can initiate connections to services declared as listening on other hosts in that zone, because no internal ACL or micro-segmentation rule is supplied.

**Rationale.** The input does not provide host-level links or intra-zone filtering. This is a documented modelling assumption, not evidence that the real network is flat.

## A4 — Service-aware reachability

A connection is considered *service reachable* only when both conditions hold: (1) an ACL/firewall rule, or A3, permits the relevant direction and port; and (2) the destination host declares a service on that port. Port `0` denotes a local-only service and is not network reachable.

We retain a separate *ACL reachability* view, because an allowed firewall rule can exist even where the service inventory is incomplete or the service is unavailable.

## A5 — Backup SSH-flow inventory discrepancy

Flows F5–F7 declare SSH backup traffic from H18 to H20, H21, and H22. The firewall permits TCP/22 from H18 to `db-zone`, but the three destination hosts do not list SSH as a service.

The LOADER reports this as a semantic warning rather than rejecting an otherwise parseable input. For the DFD, the declared data flows are represented. For service-aware reachability and attack paths, SSH is not assumed exposed on the destination unless the model is explicitly extended. This discrepancy is reported as a configuration/inventory-management gap.

## A6 — Mitigation M12 scope follows its machine-readable targets

Mitigation M12 is labelled as removal of cached domain-admin credentials from H11, but it targets trust relations T6, T9, and T4. The model applies its stated targets, not only its human-readable title.

**Rationale.** The `trusts` field is the unambiguous executable specification. The mismatch is retained and disclosed in the report.

## A7 — External DFD entities

`ext-customer`, `ext-partner`, and `ext-employee` in `data_flows` are external entities, not hosts. The Internet attacker scenario is also an external entity but is modelled separately from legitimate customers, partners, and employees.

## A8 — Trust relations are directed attack actions

A trust relation can be used only from `from_host` to `to_host`; it grants the declared privilege and must satisfy any stated `requires` condition. It is not automatically reversible and does not require an additional firewall rule unless later evidence says otherwise.

**Rationale.** Trust relations model credentials, keys, or application-level authorization, which are distinct from ordinary network reachability.

## A9 — Firewall conflict handling

The supplied firewall rules have no explicit priority/order field and currently contain only `allow` actions. The reachability implementation evaluates rules directionally by source zone/host, destination zone/host, and port. If a later input contains both an `allow` and a `deny` matching the same tuple and port, a matching `deny` overrides the `allow` (fail closed).

**Rationale.** There is no ordering semantics in the input from which a first-match policy could be inferred. Deny-overrides is conservative and has no effect on the supplied data.

## A10 — Internet pseudo-endpoint in the reachability matrix

The reachability matrix adds `internet` as a pseudo-endpoint, rather than treating it as an inventoried host. It supplies a row and column for firewall ingress and egress policy: the external DFD entities (`ext-customer`, `ext-partner`, and `ext-employee`) are mapped to this source only when checking their inbound declared data flows.

`internet` has no declared services and is not a DFD process, data store, or attacker privilege state. It therefore creates no service-aware destination reachability by itself.

**Rationale.** `network.zones` declares an Internet zone and the firewall rules use it, but `network.hosts` contains no Internet host. The pseudo-endpoint preserves those rules in a conventional rows-by-columns matrix without inventing a machine outside the inventory.
