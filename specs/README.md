# Specification register

All 23 consolidated v1.1 contracts. Audit fixes are integrated in the body; original incompatible definitions are not normative. Contract dependency cycles are interface dependencies only; use [the delivery graph](../planning/dependencies.json). Read [shared contracts](../docs/architecture/contracts.md) and [agent rules](../AGENTS.md) first.

| ID | Contract | Gates | State |
|---|---|---|---|
| [PA-01](PA-01.md) | Architecture invariants and threat model | G0 | Specified |
| [PA-02](PA-02.md) | Agent runtime and durable Temporal execution | G0, G1 | Specified |
| [PA-03](PA-03.md) | Model gateway and provider conformance | G1 | Specified |
| [PA-04](PA-04.md) | Context management and information-flow enforcement | G0, G1 | Specified |
| [PA-05](PA-05.md) | Capability registry and trusted action broker | G0, G2, G4 | Specified |
| [PA-06](PA-06.md) | Action ledger and external-effect reconciliation | G0, G4 | Specified |
| [PA-07](PA-07.md) | Approval and passkey lifecycle | G0, G1, G3, G4 | Specified |
| [PA-08](PA-08.md) | Sandbox supervisor and network isolation | G0, G2, G4 | Specified |
| [PA-09](PA-09.md) | Browser and computer-use runtime | G2, G4 | Specified |
| [PA-10](PA-10.md) | MCP connector management | G2, G4 | Specified |
| [PA-11](PA-11.md) | Secrets and credential isolation | G0, G1, G4 | Specified |
| [PA-12](PA-12.md) | Memory and hybrid retrieval | G3 | Specified |
| [PA-13](PA-13.md) | Skills registry and lifecycle | G3 | Specified |
| [PA-14](PA-14.md) | Routines and event scheduling | G5 | Specified |
| [PA-15](PA-15.md) | Multi-agent delegation and persona coordination | G0, G5 | Specified |
| [PA-16](PA-16.md) | Chat, streaming, identity and user interface | G0, G1, G4, G5 | Specified |
| [PA-17](PA-17.md) | Artifact and page management | G0, G2 | Specified |
| [PA-18](PA-18.md) | Observability, budgets and cost accounting | G0, G1, G5 | Specified |
| [PA-19](PA-19.md) | Evaluation, replay and adversarial testing | G0, G1, G2, G3, G4, G5, G6 | Specified |
| [PA-20](PA-20.md) | Backup, recovery, kill switch and operational safety | G0, G1, G2, G3, G4, G5, G6 | Specified |
| [PA-21](PA-21.md) | Personal knowledge factory integration | G6 | Specified |
| [PA-22](PA-22.md) | Proactive assistance and continuous learning | G6 | Specified |
| [PA-23](PA-23.md) | Deployment and end-to-end acceptance | G0, G1, G2, G3, G4, G5, G6 | Specified |

[Manifest](manifest.json) · [Audit trace](../docs/architecture/audit-trace.md) · [Migration ownership](../docs/architecture/migrations.md).
