# Implementation status

Snapshot: 2026-11-29. Source of truth remains the [traceability manifest](../planning/traceability.json), the [delivery graph](../planning/dependencies.json) and the per-task evidence folders; this page summarizes them and must be updated with each merged work item.

**Bottom line:** the Phase 0 foundation (gate G0) is about half built. **0 of 180 acceptance criteria pass**; ~25 are partially covered by executed tests, 2 are environment-blocked, the rest have no implementation yet. No gate is enabled, the system fence installs halted, all data is synthetic, and no real provider, connector or credential is used.

## Phase 0 work items

| Item | Scope | State | PR | Evidence |
|---|---|---|---|---|
| [W0-01](../planning/phase-0/W0-01.md) | Shared contracts, deny-first policy, M01–M03 migrations, roles/grants, CI baseline | Merged | #1 | [W0-01](../evidence/W0-01/README.md) |
| [W0-02](../planning/phase-0/W0-02.md) | Temporal root workflow, transactional outbox, durable steps, replay, Continue-As-New | Merged | #2, #4 | [W0-02](../evidence/W0-02/README.md) |
| [W0-04](../planning/phase-0/W0-04.md) | gVisor supervisor, netns/nftables isolation, egress proxy, leases with hard TTL, workspace safety | Merged (dev-VM evidence only) | #3, #5 | [W0-04](../evidence/W0-04/README.md) |
| PA-01-A05 | Invariant INV-01–12 → test matrix and guard test | Merged | #6 | [matrix](architecture/invariant-test-matrix.md) |
| [W0-03](../planning/phase-0/W0-03.md) | Mock capabilities, broker, action ledger, exact approvals, challenges, reconciliation, M04 migrations 00005–00007 | In review, CI green | #7 | `evidence/W0-03/` (on PR branch) |
| [W0-05](../planning/phase-0/W0-05.md) | Information-flow sinks, budget + 2 global model slots, tamper-evident audit, independent halt | Not started (eligible once W0-03 merges) | — | — |
| [W0-06](../planning/phase-0/W0-06.md) | Backup manifest/witness, isolated restore drill, G0 acceptance run and evidence package | Not started (after W0-05; needs OD-02) | — | — |

## Verified test baseline

Counts from independent re-runs before each merge (macOS arm64 + Docker, go1.27.4) and GitHub Actions Linux runners.

| Suite | Count | Where it runs |
|---|---|---|
| Unit, `-race` | 142 on `main` (159 with W0-03) | local + CI |
| Integration: real PostgreSQL 18 + real Temporal 1.32.2 | 39 on `main` (74 with W0-03) | local + CI |
| Real gVisor isolation (`make test-isolation`) | 13 | local nested dev VM only — not in CI, not PA-23 host |
| Documentation validation | pass | local + CI |

Defects found and fixed by verification: W0-04 fork-bomb evidence race (limit-hit not recorded), W0-02 artifact insert flake (`ON CONFLICT` on one of two unique indexes), W0-03 approval expiry rejected on Linux only (nanosecond vs microsecond timestamp precision).

## Acceptance coverage by spec

| Spec | Criteria | Partial | Blocked | Notes |
|---|---|---|---|---|
| PA-01 Invariants and policy | 6 | 6 | — | DB-backed policy activation and gate evidence pending |
| PA-02 Durable runtime | 7 | 7 | — | Child workflows (PA-15) pending |
| PA-04 Information flow | 7 | 1 | — | Sink enforcement is W0-05 |
| PA-08 Sandbox | 8 | 7 | 1 | Chromium (A07) blocked |
| PA-05 / 06 / 07 Broker, ledger, approvals | 24 | in #7 | — | Partial once #7 merges; PA-05-A04, PA-06-A06 untested |
| PA-03, PA-19, PA-23 | 24 | 1 each | 1 (PA-23-A05) | Mock model only; no target-host capacity profile |
| PA-18, PA-20 | 17 | — | — | W0-05 / W0-06 |
| PA-09–17, PA-21, PA-22 | 87 | — | — | G1–G6, not planned yet |

Invariants ([matrix](architecture/invariant-test-matrix.md)): 9 covered-partial; INV-06 (exact approvals) and INV-12 (evidence states) move to partial with #7; INV-11 (budget) awaits W0-05.

## Owner decisions blocking sign-off

- Approve or amend [ADR-011](adr/011-toolchain-and-version-pins.md) (version pins) and [ADR-012](adr/012-strict-json-decoding.md) (strict JSON decoding).
- `nexus-rpc/nexus-proto-annotations` (Temporal transitive) ships no LICENSE; gVisor runsc verified by same-origin sha512 only, no signature.
- `step_no >= 1` vs PA-02 `>= 0`; `internal/runtime` package layout vs PA-02 naming.
- Migration order: 00008 was merged before 00005–00007; any non-disposable DB must not migrate past 00008 before #7 lands (goose refuses out-of-order, tested).
- OD-02 off-host backup destination, key escrow, independent witness location, RPO/RTO — needed for W0-06.
- Production hardening: Temporal mTLS, separate non-root egress daemon, systemd `KillMode=control-group`.
- A PA-23 Linux target host for isolation and capacity evidence.

## After G0 (not yet planned)

| Gate | Specs | Capability | Blocked on |
|---|---|---|---|
| G1 | PA-03, 07, 11, 16, 18 | Real model provider, passkeys, chat/API, secrets | OD-03, OD-04 |
| G2 | PA-09, 10, 17 | Public research browser, anonymous MCP, artifacts/pages | OD-06 |
| G3 | PA-12, 13 | Memory/retrieval, skills | embedding model choice |
| G4 | PA-09, 10, 11 | Authenticated connectors and real account actions | OD-05 |
| G5 | PA-14, 15 | Routines, delegation | OD-07 |
| G6 | PA-21, 22 | Knowledge factory, proactive assistance | OD-08 |
| Release | PA-23 | Deployment and end-to-end acceptance, project license | OD-10 |

See [open decisions](../planning/open-decisions.md) and [release gates](../planning/release-gates.md).
