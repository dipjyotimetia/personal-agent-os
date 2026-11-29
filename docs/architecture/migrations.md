# Migration ownership and staged delivery

Logical schema definitions live in owning PA files. No actual migration SQL in this archive. W0-01 compiles shared contracts and drafts executable Goose migration inventory. The executable M01-M03 inventory is in [migration inventory](migration-inventory.md). pgx/sqlc; separate Postgres app, Temporal persistence and visibility DB roles. Temporal's supported server schema tooling is separate from app Goose; verify actual versions during G0. No runtime DDL or fake substitute tables.

| Stage | Owner slices / tables | Blocking notes |
|---|---|---|
| M01 | PA-16 users/auth_sessions/passkeys/chat sessions base; PA-01 policy_revisions/feature_gates/policy_decisions; PA-20 system_state/restore_epochs | Bootstrap synthetic only in tests, real passkeys G1; fence initialized halted. |
| M02 | PA-15 bots/bot_revisions; PA-17 artifact_blobs/artifacts/refs base | Add bot FK to chat session once both exist; artifact run FK after M03. |
| M03 | PA-02 runs/run_steps/outbox/inbox; PA-04 context_items/provenance_edges/context_snapshots/sink_policies/release_grants | Deferred refs to later model policy, action/approval; verify DAG. |
| M04 | PA-05 capability_manifests/reviews/bot_capabilities/capability_leases; PA-06 actions/attempts/reconciliation; PA-07 approvals/challenges/rules/drafts; PA-18 budget/allocations/prices/cost/audit | Add circular action-attempt/approval FKs only after both exist; validate constraints. W0-03 delivered 00005-00007 (PA-18 audit subset only; budget/allocations/prices/cost tables move to W0-05, see [inventory](migration-inventory.md)). |
| M05 | PA-08 sandbox_profiles/leases/events; PA-03 model policies/revisions/calls/embedding_versions; PA-16 events/cursors/messages/idempotency; PA-19 minimal gate evidence/eval records; PA-23 deployment records | Actual Temporal schema init outside app. Add earlier model policy FKs. |
| M06 | PA-17 full artifact pages/GC/holds/download; PA-10 connectors/accounts/discoveries/bindings/cursors | G2 anonymous/mock only; add account FKs to earlier manifests/actions. |
| M07 | PA-12 memories/source links/embeddings/journal/entities/edges/reviews/tombstones; PA-13 skills/revisions/proposals/publications/use; PA-19 evaluation suites/results/full evidence | Evaluation schema before publication; exact internal approval PA-07. |
| M08 | PA-11 secret versions/key metadata/OAuth enrollment/refresh attempts; PA-09 browser profiles/recipes/sessions/takeover; PA-10 credentialed bindings | G4 gate; broker-only secret grants. |
| M09 | PA-14 routines/revisions/occurrences/inbound events/webhook keys; PA-15 delegation edges/results; PA-16 channel links/notifications | FKs to existing root runs/typed actions. |
| M10 | PA-21 knowledge sources/revisions/receipts/candidates/heads/factory bindings; PA-22 feedback/signals/proposals/suggestions/metrics; PA-20 backup/recovery/emergency records as needed; PA-23 deployment evidence completion | PA-20 backup/restore minimal records are needed in G0, deliver early (M05 slice); full recovery enhancements here. |

Each table owns id, owner scope and row constraints in its spec. Early slices may add nullable fields only while feature disabled; later migration backfills and validates owner-scoped FK and NOT NULL before gate. Never bypass validation. Composite references to immutable versions require `(owner_id, id, version)` unique where needed. Global blobs don't grant owner access. Use synthetic two-owner fixtures, role-grant tests and clean/upgrade migration. No external I/O in transaction. CAS revisions, lock order, outbox/inbox uniqueness, partial unique indexes and enum CHECK. Schema changes record compatibility and rollback/forward plan; no blind down migrations with live data. Preserve audit/ledger history.

## Evidence requirements

- Migration inventory filename/version, table owner and prerequisites, up path and compatibility range.
- Clean DB and prior schema upgrade, role grants, cross-owner FK rejection and negative constraints.
- Tests for concurrent unique claims/approval consumption, publication CAS, budget locks, GC and lineage cycle.
- Postgres/Temporal schema version in deployment manifest; restore/replay after upgrade. Do not claim this guide executed SQL.
