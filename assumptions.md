# Modelling assumptions — Task 1

`network.json` does not describe every detail needed for a DFD, a reachability matrix and an attack graph. The following assumptions keep the model consistent and reproducible.

## A1 — Default deny between zones

Inter-zone traffic is treated as blocked unless a firewall rule explicitly allows it. The input contains allow rules but no general catch-all rule, so assuming that unspecified traffic is allowed would make the segmentation meaningless.

## A2 — Stateful firewall replies

A firewall rule allows a connection to start only in the direction written in the rule. Replies to that established connection are allowed, but they do not create a separate reverse route that an attacker can initiate.

## A3 — Connectivity inside the same zone

The input does not include internal ACLs or micro-segmentation rules. Hosts in the same zone are therefore assumed to be able to connect to each other’s declared network services. This is a modelling choice, not evidence that the real network is flat.

## A4 — A reachable port needs a service

For a service to be reachable, two things must be true: the firewall policy (or A3) allows the port, and the destination actually exposes a matching service. Services on port `0` are local only and are never treated as network reachable.

An ACL-only view is also kept. It is useful when the firewall allows a port but the service inventory is incomplete.

## A5 — SSH backup-flow discrepancy

F5, F6 and F7 say that H18 backs up H20, H21 and H22 over SSH. The firewall allows H18 to use TCP/22 towards `db-zone`, but the three database hosts do not list SSH as a service.

These flows remain in the DFD because they are declared in the input. In the service-aware reachability matrix and later attack graph, SSH is not assumed to be available on the databases. The loader reports the problem as a warning instead of rejecting the whole input.

## A6 — Scope of M12

M12 is named as a mitigation for cached Domain Admin credentials on H11, but its `trusts` field contains T6, T9 and T4. The machine-readable targets in the `trusts` field are used because they can be applied consistently by the model.

## A7 — External entities

`ext-customer`, `ext-partner` and `ext-employee` are external DFD entities, not internal hosts. The Internet attacker used in the attacker scenarios is also external, but it is kept separate from these legitimate users.

## A8 — Directed trust relations

A trust relation only works from `from_host` to `to_host`, with the privilege and any prerequisite written in the input. It is not automatically reversible. Trust is also different from normal network reachability: it represents credentials, keys or authorization, not a firewall rule.

## A9 — Conflicting firewall rules

The supplied file has no rule order or priority and currently contains only allow rules. If a future version contains both an allow and a deny for the same source, destination and port, the deny takes precedence. This is the conservative choice and does not change the result for the current input.

## A10 — Internet pseudo-endpoint

The reachability matrix contains an `internet` pseudo-endpoint. It is not a real host, process, data store or attacker privilege state. It exists because the firewall rules use the Internet zone but the inventory has no Internet host.

It gives the matrix a row and column for inbound and outbound Internet policy. When checking declared flows from `ext-customer`, `ext-partner` or `ext-employee`, the source is mapped to this pseudo-endpoint. It has no declared services, so it does not create service reachability by itself.
