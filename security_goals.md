# Security goals — Task 1

The three goals below are already defined in `network.json`. The following sections explain why they are suitable attack-graph goals and what it means to reach each one.

In this project, a goal has four parts: the target host, the minimum privilege on that host, the security property that is affected, and the business consequence. Privileges are ordered as `none < user < root`, so root also meets a goal that only requires user access.

The model only has host-level privileges. It does not contain database roles, table permissions or application-level permissions. For this reason, the goals are an approximation of what an attacker can do after reaching a host; they are not a claim that every local account has the same permissions in a real system.

## G1 — Exfiltrate customer PII

The goal is to obtain root access to H20 and exfiltrate customer PII and payment tokens. This is a confidentiality breach.

H20 is the customer database (`db-customers`) and has criticality 5. It stores `customer-pii` and `payment-tokens`, so compromising it has an obvious privacy and payment-security impact. The application server H17 reaches H20 on MySQL/3306 for flow F3, and T9 models database credentials stored in the H17 configuration.

Root on H20 is required because the goal is a full compromise of the database host, not only a normal database login. Root access can bypass the usual application and database controls and gives access to data files, configurations and secrets. This makes G1 the main customer-data confidentiality goal.

## G2 — Take over the domain

The goal is to obtain root access to H13 and take over the domain. The main security concern is integrity.

H13 is the domain controller (`dc01`) and also has criticality 5. Its assets include the Active Directory database and password hashes. It exposes LDAP, SMB and Netlogon, and it contains the Administrator account.

The main impact here is integrity: an attacker with root on the domain controller can change accounts, groups, authentication material and domain policies. The impact is not limited to H13 because domain administration can be used against other systems. The goal is also well connected to the rest of the model: T6 represents cached Domain Admin credentials from H11 to H13, while T7 and T8 represent Domain Admin access from H13 to H14 and H26.

## G3 — Read payroll and ledger data

The goal is to obtain user access to H21 and read payroll and ledger data. This is a confidentiality breach.

H21 is the finance database (`db-finance`) with criticality 5. It stores `ledger` and `payroll` data. H17 is allowed to connect to its PostgreSQL service on port 5432 for flow F4, and T3 represents backup-agent credentials from H18 to H21.

This goal only requires user access because the intended impact is reading finance data, not taking over the database server. In this simplified model, `user on H21` means an attacker has a user context that can access the finance data. The input does not provide more detailed database permissions, so using user access is the most reasonable minimum privilege for this goal.

## Why these three goals

The three goals cover separate business impacts: a breach of customer and payment data in G1, loss of control of the domain in G2, and disclosure of payroll and ledger data in G3. This avoids treating different consequences of an attack as if they were the same objective.

All three targets have criticality 5 and are connected to the rest of the network through firewall rules, services, data flows or trust relations. This makes them useful final states for the attack graph and later for comparing mitigations.

H22, the HR database, is still important and will be considered in the DFD and STRIDE analysis. It is not a separate attack-graph goal because the three existing goals already cover the main distinct impacts, and the scenario describes H22 as fully patched.

Reaching a goal is not assumed to be possible just because it is listed here. The attack graph in Task 4 will check reachability, vulnerabilities, privilege requirements and trust relations before it generates a path.
