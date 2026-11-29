# Phase 0 — Codex backlog

Goal: prove the architecture on a single host with synthetic data and mock providers/connectors before enabling any real personal credentials or external mutations. No calendar estimate before actual profile. Each work item is a focused PR, evidence and stop conditions. W0-01 is merged; W0-02 and W0-04 are in review (W0-04 with nested dev-VM evidence only; production host blocked); W0-03 is in review (synthetic mock evidence); W0-05 and W0-06 are planned. [Machine-readable graph](../dependencies.json) · [Release gates](../release-gates.md) · [Agent rules](../../AGENTS.md).

```mermaid
flowchart TD
  A[W0-01 Shared contracts] --> B[W0-02 Temporal]
  A --> D[W0-04 Sandbox isolation]
  B --> C[W0-03 Broker and ledger]
  C --> E[W0-05 Integrate guards]
  D --> E
  E --> F[W0-06 Restore and G0 evidence]
```

| Task | Objective | Prerequisites | State |
|---|---|---|---|
| [W0-01](W0-01.md) | Bootstrap repository, shared contracts and migration ownership | None | Merged |
| [W0-02](W0-02.md) | Temporal workflow and transactional outbox | W0-01 | Merged |
| [W0-03](W0-03.md) | Mock broker, ledger, approvals and reconciliation | W0-01, W0-02 | In review — [evidence](../../evidence/W0-03/README.md); synthetic mock only, every criterion pending/partial |
| [W0-04](W0-04.md) | gVisor supervisor and actual network isolation | W0-01 | In review — dev-VM evidence; PA-23 host and Chromium blocked |
| [W0-05](W0-05.md) | Integrate information flow, budget, audit and kill switch | W0-02, W0-03, W0-04 | Planned |
| [W0-06](W0-06.md) | Coordinated backup, isolated restore and G0 evidence | W0-05 | Planned |

W0-01 first. W0-02 and W0-04 may run independently after W0-01; W0-03 after W0-02; W0-05 after both branches; W0-06 after integration. No parallel schema owner edits. Split PRs by migration/contract ownership and reconcile shared types before merge. Do not claim the backlog implements features.
