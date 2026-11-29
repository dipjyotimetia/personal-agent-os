# Migration inventory (W0-01c M01-M03, W0-03 M04, W0-04 M05 sandbox)

Executable inventory derived from the headers of [`migrations/*.sql`](../../migrations/). Stage ownership and ordering rules are in the [migration plan](migrations.md); roles and grants in [role-grants](role-grants.md). Later stages (M04+) must append rows here in the same PR that adds the migration.

## Tooling

- Migration tool: `github.com/pressly/goose/v3` v3.30.2 (ADR-011), SQL migrations embedded by [`migrations/embed.go`](../../migrations/embed.go), applied by `internal/store.Migrate` / `cmd/pa-migrate`. Version table `pa.goose_db_version`; Postgres session advisory locker.
- Every migration runs as `pa_migrator` (`SET ROLE`) with `search_path = pa`, in schema `pa`. M01 aborts unless that holds, the runtime roles exist and none is a member of `pa_migrator`.
- Roles and schema come from the administrator-run [bootstrap](../../migrations/bootstrap/roles.sql) (not a Goose migration; `CREATE ROLE` needs privileges the migrator must not hold).
- Tested database: PostgreSQL 18 (`pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa`). No extension is created by M01-M05 (M04 uses the built-in `sha256(bytea)`). Other PostgreSQL majors are untested.
- Temporal's own persistence/visibility schema is separate and not managed by Goose. W0-02 sets it up with the supported `temporal-sql-tool` (`temporalio/admin-tools:1.32.2`, plugin `postgres12`: `setup-schema -v 0.0` then `update-schema -d schema/postgresql/v12/{temporal,visibility}/versioned`) in its own PostgreSQL 18 cluster, databases `temporal` (persistence schema 1.19, role `temporal_persistence`) and `temporal_visibility` (visibility schema 1.14, role `temporal_visibility`); no application role exists there and neither Temporal role can connect to the other database (`TestW0_02a_TemporalProductionShape`).
- W0-02 needed **no application schema change**: it reuses `runs`, `run_steps`, `outbox`, `inbox` (00003) and the existing grants. Version 00004 (reserved for PA-02 `m03b`) remains unused.

## Inventory

| Version | File | Stage | Owning PA | Tables | Prerequisites | Deferred references |
|---|---|---|---|---|---|---|
| 00001 | `00001_m01_identity_policy_system.sql` | M01 | PA-16, PA-01, PA-20 | `users`, `passkeys`, `auth_sessions`, `sessions` (PA-16); `policy_revisions`, `feature_gates` (global), `policy_decisions` (PA-01); `system_state` (global singleton, initialized HALTED), `restore_epochs` (global) (PA-20). Also shared domains `pa_id`, `pa_digest`, `pa_revision`, `pa_generation`, `pa_ident`, `pa_enum_*` and guard/helper functions. | Bootstrap applied; migrator role; empty or fresh schema `pa` | `policy_revisions.policy_ref` (M02), `sessions.bot_id` (M02), `policy_decisions.run_id` (M03), `policy_decisions.capability_id` (M04), evidence refs (M05) |
| 00002 | `00002_m02_bots_artifacts.sql` | M02 | PA-17, PA-15 | `artifact_blobs` (global), `artifacts`, `artifact_refs` (PA-17); `bots`, `bot_revisions` (PA-15) | 00001 | Adds `sessions -> bots` and `policy_revisions -> artifacts` composite FKs. Still deferred: `artifacts.run_id` (added in 00003), `bot_revisions.model_policy_revision` (M05), `bot_revisions.approval_action_id` (M04) |
| 00003 | `00003_m03_runs_outbox_lineage.sql` | M03 | PA-02, PA-04 | `runs`, `run_steps`, `outbox`, `inbox` (global) (PA-02); `context_items`, `provenance_edges`, `context_snapshots`, `sink_policies`, `release_grants` (PA-04) | 00002 | Adds `artifacts -> runs` and `policy_decisions -> runs` composite FKs. Still deferred: `context_snapshots.model_policy_revision` (M05), `release_grants.authorization_action_id` (M04, NOT NULL before gate), `release_grants.account_id` and `sink_policies.target_id` (M06) |
| 00005 | `00005_m04_capabilities_actions.sql` | M04 | PA-05, PA-06 (+ PA-20 helper) | `capability_manifests`, `manifest_reviews`, `bot_capabilities`, `capability_leases` (PA-05); `actions`, `action_attempts`, `reconciliation_observations` (PA-06); functions `pa_fence_share()` (SECURITY DEFINER fence FOR SHARE lock), `pa_acting_as(role)`, `pa_target_shape_valid(jsonb)`; column `policy_decisions.capability_version` | 00003 (runs, run_steps, artifacts, policy_revisions, bots, system_state) | Adds `policy_decisions -> capability_manifests`, `release_grants.authorization_action_id -> actions`, `bot_revisions.approval_action_id -> actions`, circular `actions.latest_attempt_id -> action_attempts` and `actions.evidence_ref -> reconciliation_observations` (all NOT VALID then VALIDATE). Still deferred: `*.account_id` (PA-10, M06), manifest input/output policy linkage (PA-04) |
| 00006 | `00006_m04_approvals.sql` | M04 | PA-07 | `approvals`, `webauthn_challenges`, `rules`, `drafts`, `draft_revisions` | 00005 (actions, action_attempts), 00001 (auth_sessions, passkeys owned by PA-16) | Adds circular `action_attempts(owner_id, action_id, authorization_id, authorization_revision) -> approvals` and `approvals.challenge_id -> webauthn_challenges` (NOT VALID then VALIDATE). `rules.account_id` deferred (M06) |
| 00007 | `00007_m04_audit.sql` | M04 | PA-18 (audit subset) | `audit_log`, `audit_head` | 00001 (users) | None. Budget tables of the M04 row (`budget_accounts`, `budget_reservations`, `reservation_allocations`, `child_allocations`, `price_versions`, `cost_events`) and `model_execution_leases` are NOT created: no M04 table references them and their reservation logic is W0-05b; they land with W0-05 in a version > 00008 |
| 00008 | `00008_m05_sandbox.sql` | M05 | PA-08 | `sandbox_profiles` (global, fixed host templates), `sandbox_leases`, `sandbox_events` (W0-04) | 00003 (users, runs, artifacts, system_state) | `sandbox_leases.account_id` (PA-10 accounts, M06); enabled auth profile forbidden by CHECK until the G4 migration |

Version 00004 (reserved for PA-02 `m03b`) remains unused. 00005-00007 (M04, W0-03) were merged after 00008 (M05 sandbox, W0-04); 00008 depends only on 00001-00003, so on a fresh database Goose applies 1, 2, 3, 5, 6, 7, 8 in version order (`TestW0_03_MigrationOrderFreshDB`). A database that already applied 00008 without 00005-00007 (a W0-04-only build) is refused by Goose with "detected 3 missing (out-of-order) migrations lower than database version (8): versions 5,6,7" (`TestW0_03_MigrationOrderMissingRefused`): such a database must be recreated (disposable test databases only exist) or the owner must approve an explicit out-of-order policy; no out-of-order option is enabled.

All owner-scoped tables have `owner_id NOT NULL`, `UNIQUE (owner_id, id)` and composite foreign keys that include `owner_id`; global tables are marked in their headers. Identifiers are application-generated (no DB default). Deferred columns exist as nullable columns without foreign keys until their target table exists.

## Compatibility

- Application code at this commit requires exactly schema version 00008 with 00001-00003 and 00005-00008 applied. `TestW0_01c_MigrationInventory` asserts the seven embedded versions, their order, stage headers (M01, M02, M03, M04 x3, M05), owning-PA headers and guarded dev-only Down sections.
- Forward compatibility: M04+ migrations add tables and the deferred composite FKs only after the target exists, validating existing rows first (`TestW0_01c_UpgradeDanglingRefFailsClosed` shows an unsatisfiable deferred FK aborts rather than being skipped).
- Upgrade path tested: clean install, idempotent re-run, upgrade from an M01-only database preserving data (`test/integration/migrate_test.go`) and from an M03 database with data to 00008 through 00005-00007 (`TestPA08_UpgradeFromM03PreservesData`); every constraint is validated after a fresh migrate (`TestW0_03_MigrationOrderFreshDB`).
- No backward compatibility range is promised before G0; running an older binary against a newer schema is unsupported.

## M04 safer restrictions relative to the PA-05/06/07/18 schema text

- `actions.canonical` stores the canonical encoding inline (<= 64 KiB) with `CHECK (digest = sha256(canonical))` instead of a `canonical_ref` artifact (PA-17 blob storage does not exist yet); `actions.proposal_ref` (model response artifact), `labels`, `side_effect`, `approval_floor` added; `idempotency_key = 'pa-' || id` (stable, secret-free).
- Fences are stored as `restore_epoch`/`halt_generation` columns on actions, attempts, leases and approvals (spec: `fence jsonb`) so constraints can compare them.
- Retry disabled: `retry_class` has no `provider_idempotent` value and `actions_retry_disabled` forbids `retry_authorized`.
- `action_attempts.lease_id` (action-bound lease) added; one attempt per approval (`UNIQUE authorization_id`), one dispatching attempt per action, one lease per action.
- `reconciliation_observations.evidence` is a bounded safe jsonb summary plus `evidence_digest` (spec `evidence_ref`); the action's `evidence_ref` points at the observation row.
- `approvals.challenge_id`, `reason_code` added; one live approval per action; allow requires `decision_method = 'webauthn_uv'`, session and assertion metadata digest.
- `rules`: standing allow cannot be enabled; no wildcard matcher.
- `audit_log` hash is computed in Go (canonical encoding v1); the DB enforces contiguity and head consistency only.

## Rollback and forward plan

There is no production database. Down sections exist for development only and **refuse to run when the tables hold data** (`TestW0_01c_DevDownGuarded`). With live data the plan is forward-fix or a fenced restore from a coordinated backup (PA-20, [recovery runbook](../runbooks/recovery.md)); never a blind down migration, and audit/ledger history must be preserved. A failed migration is rolled back by PostgreSQL's transactional DDL (each file is applied in a transaction by Goose); recovery is a new forward migration with its own inventory row.
