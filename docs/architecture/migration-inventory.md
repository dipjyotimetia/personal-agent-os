# Migration inventory (W0-01c M01-M03, W0-04 M05 sandbox)

Executable inventory derived from the headers of [`migrations/*.sql`](../../migrations/). Stage ownership and ordering rules are in the [migration plan](migrations.md); roles and grants in [role-grants](role-grants.md). Later stages (M04+) must append rows here in the same PR that adds the migration.

## Tooling

- Migration tool: `github.com/pressly/goose/v3` v3.30.2 (ADR-011), SQL migrations embedded by [`migrations/embed.go`](../../migrations/embed.go), applied by `internal/store.Migrate` / `cmd/pa-migrate`. Version table `pa.goose_db_version`; Postgres session advisory locker.
- Every migration runs as `pa_migrator` (`SET ROLE`) with `search_path = pa`, in schema `pa`. M01 aborts unless that holds, the runtime roles exist and none is a member of `pa_migrator`.
- Roles and schema come from the administrator-run [bootstrap](../../migrations/bootstrap/roles.sql) (not a Goose migration; `CREATE ROLE` needs privileges the migrator must not hold).
- Tested database: PostgreSQL 18 (`pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa`). No extension is created by M01-M03. Other PostgreSQL majors are untested.
- Temporal's own persistence/visibility schema is separate and not managed by Goose. W0-02 sets it up with the supported `temporal-sql-tool` (`temporalio/admin-tools:1.32.2`, plugin `postgres12`: `setup-schema -v 0.0` then `update-schema -d schema/postgresql/v12/{temporal,visibility}/versioned`) in its own PostgreSQL 18 cluster, databases `temporal` (persistence schema 1.19, role `temporal_persistence`) and `temporal_visibility` (visibility schema 1.14, role `temporal_visibility`); no application role exists there and neither Temporal role can connect to the other database (`TestW0_02a_TemporalProductionShape`).
- W0-02 needed **no application schema change**: it reuses `runs`, `run_steps`, `outbox`, `inbox` (00003) and the existing grants. Version 00004 (reserved for PA-02 `m03b`) remains unused.

## Inventory

| Version | File | Stage | Owning PA | Tables | Prerequisites | Deferred references |
|---|---|---|---|---|---|---|
| 00001 | `00001_m01_identity_policy_system.sql` | M01 | PA-16, PA-01, PA-20 | `users`, `passkeys`, `auth_sessions`, `sessions` (PA-16); `policy_revisions`, `feature_gates` (global), `policy_decisions` (PA-01); `system_state` (global singleton, initialized HALTED), `restore_epochs` (global) (PA-20). Also shared domains `pa_id`, `pa_digest`, `pa_revision`, `pa_generation`, `pa_ident`, `pa_enum_*` and guard/helper functions. | Bootstrap applied; migrator role; empty or fresh schema `pa` | `policy_revisions.policy_ref` (M02), `sessions.bot_id` (M02), `policy_decisions.run_id` (M03), `policy_decisions.capability_id` (M04), evidence refs (M05) |
| 00002 | `00002_m02_bots_artifacts.sql` | M02 | PA-17, PA-15 | `artifact_blobs` (global), `artifacts`, `artifact_refs` (PA-17); `bots`, `bot_revisions` (PA-15) | 00001 | Adds `sessions -> bots` and `policy_revisions -> artifacts` composite FKs. Still deferred: `artifacts.run_id` (added in 00003), `bot_revisions.model_policy_revision` (M05), `bot_revisions.approval_action_id` (M04) |
| 00003 | `00003_m03_runs_outbox_lineage.sql` | M03 | PA-02, PA-04 | `runs`, `run_steps`, `outbox`, `inbox` (global) (PA-02); `context_items`, `provenance_edges`, `context_snapshots`, `sink_policies`, `release_grants` (PA-04) | 00002 | Adds `artifacts -> runs` and `policy_decisions -> runs` composite FKs. Still deferred: `context_snapshots.model_policy_revision` (M05), `release_grants.authorization_action_id` (M04, NOT NULL before gate), `release_grants.account_id` and `sink_policies.target_id` (M06) |
| 00008 | `00008_m05_sandbox.sql` | M05 | PA-08 | `sandbox_profiles` (global, fixed host templates), `sandbox_leases`, `sandbox_events` (W0-04) | 00003 (users, runs, artifacts, system_state) | `sandbox_leases.account_id` (PA-10 accounts, M06); enabled auth profile forbidden by CHECK until the G4 migration |

Versions 00004-00007 are reserved for other Phase 0 work items (M04 and sibling M05 owners) and are intentionally absent at this commit. Goose applies by version order and, by default, refuses a lower-numbered migration that appears after a higher one has been applied ("missing migration"); the reserved versions must therefore land before any database is migrated past 00008 outside disposable test databases, or the owner must approve an explicit out-of-order policy. 00008 depends only on 00001-00003.

All owner-scoped tables have `owner_id NOT NULL`, `UNIQUE (owner_id, id)` and composite foreign keys that include `owner_id`; global tables are marked in their headers. Identifiers are application-generated (no DB default). Deferred columns exist as nullable columns without foreign keys until their target table exists.

## Compatibility

- Application code at this commit requires exactly schema version 00008 (00001-00003 + 00008). `TestW0_01c_MigrationInventory` asserts the four embedded versions, their order, owning-PA headers and guarded dev-only Down sections.
- Forward compatibility: M04+ migrations add tables and the deferred composite FKs only after the target exists, validating existing rows first (`TestW0_01c_UpgradeDanglingRefFailsClosed` shows an unsatisfiable deferred FK aborts rather than being skipped).
- Upgrade path tested: clean install, idempotent re-run, upgrade from an M01-only database preserving data (`test/integration/migrate_test.go`) and from an M03 database with data to 00008 (`TestPA08_UpgradeFromM03PreservesData`).
- No backward compatibility range is promised before G0; running an older binary against a newer schema is unsupported.

## Rollback and forward plan

There is no production database. Down sections exist for development only and **refuse to run when the tables hold data** (`TestW0_01c_DevDownGuarded`). With live data the plan is forward-fix or a fenced restore from a coordinated backup (PA-20, [recovery runbook](../runbooks/recovery.md)); never a blind down migration, and audit/ledger history must be preserved. A failed migration is rolled back by PostgreSQL's transactional DDL (each file is applied in a transaction by Goose); recovery is a new forward migration with its own inventory row.
