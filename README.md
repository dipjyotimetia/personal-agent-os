# Personal Agent OS — V3

A documentation-first blueprint for a single-owner, self-hosted personal AI assistant. The system is intended to support durable tasks, controlled computer use, private memory, human-authorized actions and evidence-backed learning. **No application is implemented in this repository.**

The canonical baseline is the consolidated V3 / specification v1.1 export. The 23 audited contracts incorporate their V1.1 corrections directly, rather than asking implementers to merge incompatible amendments. Original Notion page links are retained for traceability. See [audit trace](docs/architecture/audit-trace.md). This is a consolidated editorial export, not a byte-for-byte snapshot of Notion.

## Start here

| Document | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Mandatory implementation-agent rules and first assignment |
| [Architecture](docs/architecture/system-design.md) | Goals, boundaries, component and runtime views |
| [Shared contracts](docs/architecture/contracts.md) | Cross-spec types, state ownership, authorization, event and schema conventions |
| [23 specifications](specs/README.md) | Detailed interfaces, schema contracts, recovery and acceptance scenarios |
| [Migration plan](docs/architecture/migrations.md) | Ordered schema ownership and deferred foreign keys |
| [Threat model](docs/architecture/threat-model.md) | Assets, trust boundaries, threat controls and residual risks |
| [ADRs](docs/adr/README.md) | Proposed decisions, templates and validation triggers |
| [Phase 0 backlog](planning/phase-0/README.md) | Codex work items, dependencies and stop conditions |
| [Release gates](planning/release-gates.md) | Evidence required for G0–G6 |
| [Dependency manifest](planning/dependencies.json) | Acyclic work-item graph; spec-level ports may be cyclic |
| [Traceability manifest](planning/traceability.json) | Acceptance IDs and pending implementation evidence |
| [Recovery runbook](docs/runbooks/recovery.md) | Planned halt, backup, restore and resume procedures |

## Intended stack

Go modular monolith (API, worker and trusted broker process roles), Temporal, PostgreSQL + pgvector, pgx/sqlc + Goose, React/TypeScript/Vite, official Go MCP SDK, gVisor, restricted supervisor, Docker Compose, Tailscale, optional Ollama, SOPS/age or KMS, OpenTelemetry. Versions are intentionally not pinned until the real Phase 0 compatibility spike. No Kubernetes, River, Kafka, Redis or separate vector database in the baseline.

## Validate documentation

Requirements: Python 3.10+ (standard library only). From the repository root:

```sh
python3 scripts/validate_docs.py
# To verify this ZIP contains no application implementation:
python3 scripts/validate_docs.py --bootstrap
```

This validates documentation structure, local links, acceptance IDs, manifest consistency, source references and delivery DAG. It does **not** compile Go sketches, run SQL, verify external links, prove safety or satisfy G0. The GitHub workflow runs the same validation on PRs and pushes after the repository is published.

## First implementation task

Initialize a private repository and review the publication checklist before publishing any personal Notion URLs or architecture assumptions. Assign Codex **W0-01 only**, after reading AGENTS.md and the shared contracts. Keep all privileged feature gates disabled; use synthetic data, mock connectors and provider fixtures. Do not add application code as part of this documentation bootstrap.

## Contribution and licensing

Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md) and [LICENSE-PENDING.md](LICENSE-PENDING.md). The previous architecture explicitly required owner approval of a project license. Apache-2.0 is a proposed option only, included in [licensing notes](docs/licensing/README.md); no active project license has been applied. Until the owner chooses one, do not represent this as OSI-licensed software or accept external code contributions.

## Status

All specifications are **specified, not implemented**. The unresolved runtime, owner policy, credential, hardware, restore and factory compatibility decisions are listed in [open decisions](planning/open-decisions.md). No service, database, cloud resource, credentials, GitHub repository or GitHub issues have been created by this ZIP.
# personal-agent-os
