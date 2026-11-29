# Database roles and grant matrix (M01–M05)

Status: implemented by W0-01c ([M01](../../migrations/00001_m01_identity_policy_system.sql), [M02](../../migrations/00002_m02_bots_artifacts.sql), [M03](../../migrations/00003_m03_runs_outbox_lineage.sql), [bootstrap](../../migrations/bootstrap/roles.sql)), W0-03 (M04: [00005](../../migrations/00005_m04_capabilities_actions.sql), [00006](../../migrations/00006_m04_approvals.sql), [00007](../../migrations/00007_m04_audit.sql); `TestPA05_A06_AUD05_RoleSeparationM04`) and W0-04 (M05 sandbox); verified by `test/integration` (`TestPA01_A04_*`). Role intent follows the [threat model role matrix](threat-model.md) and [ADR-001](../adr/001-go-modular-monolith-and-role-separation.md). Later stages (M04+) must extend this file with every new grant.

## Identities

| Role | Kind | Purpose |
|---|---|---|
| `pa_migrator` | NOLOGIN group | Owns schema `pa` and every object; runs Goose (`SET ROLE pa_migrator`). Never a runtime identity. |
| `pa_api` | NOLOGIN group | PA-16 API: identity/session, chat sessions, bots, policy revisions, run creation + root outbox insert. |
| `pa_worker` | NOLOGIN group | Workflow activities/gateway: steps, artifacts, context/lineage, outbox relay, release consumption. |
| `pa_broker` | NOLOGIN group | Typed dispatch: reads fence/policy/runs/artifacts/release grants, consumes grants, inbox. |
| `pa_supervisor` | NOLOGIN group | Halt fence (`system_state`) only. |
| `pa_backup` | NOLOGIN group | Read-only snapshot of every application table. |

Operators create LOGIN members (`CREATE ROLE x LOGIN IN ROLE pa_api`) out of band; passwords are never in the repository. All group roles are `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`, re-asserted by the bootstrap. M01 aborts unless `current_user = pa_migrator`, the runtime roles exist and none is a member of `pa_migrator`.

**Why a separate bootstrap script, not a Goose migration:** `CREATE ROLE` needs `CREATEROLE`/superuser. Putting it in Goose would force the migration identity to hold `CREATEROLE` (it could then mint or alter roles, including granting itself runtime membership). The bootstrap is idempotent, run once per database by an administrator (`make migrate` / `pa-migrate -bootstrap`, test harness), and Goose fails closed if it was skipped.

Database/schema level: `REVOKE ALL ON DATABASE … FROM PUBLIC` (no TEMP, no implicit CONNECT), `CONNECT` to the six group roles; `REVOKE ALL ON SCHEMA public FROM PUBLIC`; schema `pa` owned by `pa_migrator`, `USAGE` only for runtime roles; `ALTER DATABASE … SET search_path = pa`. No runtime role has `CREATE` on any schema, `TEMP`, `DELETE`, `TRUNCATE`, `REFERENCES` or `TRIGGER` on any table.

## Table grants

S = SELECT, I = INSERT, U(cols) = column-level UPDATE, S(cols) = column-level SELECT, — = none. `pa_backup` has S on every application table listed here (not on `goose_db_version`) and nothing else.

| Table (owner PA) | pa_api | pa_worker | pa_broker | pa_supervisor |
|---|---|---|---|---|
| users (PA-16) | S, I, U(display_name, timezone, state, revision, updated_at) | S(id, owner_id, timezone, state) | — | — |
| passkeys (PA-16) | S, I, U(sign_count, backup_state, label, revoked_at) | — | — | — |
| auth_sessions (PA-16) | S, I, U(last_seen_at, revoked_at) | — | — | — |
| sessions (PA-16, chat) | S, I, U(bot_id, title, state, revision, updated_at) | S | — | — |
| policy_revisions (PA-01) | S, I, U(state, activated_at, retired_at) | S | S | — |
| feature_gates (PA-01, global) | S | S | S | S |
| policy_decisions (PA-01) | S, I | S, I | S, I | — |
| system_state (PA-20, global) | S | S | S | S, U(halted, halt_generation, restore_epoch, mutation_enabled, revision, reason_code, updated_at) |
| restore_epochs (PA-20, global) | S | S | S | S |
| artifact_blobs (PA-17, global) | S, I, U(state, verified_at) | S, I, U(state, verified_at) | S | — |
| artifacts (PA-17) | S, I, U(state, revision, updated_at) | S, I, U(state, revision, updated_at) | S | — |
| artifact_refs (PA-17) | S, I | S, I | — | — |
| bots (PA-15) | S, I, U(active_revision, is_primary, state, revision, updated_at) | S | — | — |
| bot_revisions (PA-15) | S, I | S | — | — |
| runs (PA-02) | S, I, U(status, revision, cancel_requested_at, updated_at) | S, I, U(status, revision, terminal_reason, outcome_ref, updated_at) | S | — |
| run_steps (PA-02) | S | S, I, U(status, checkpoint_ref, response_ref, attempt_generation, committed_at, updated_at) | — | — |
| outbox (PA-02) | I | S, I, U(attempts, available_at, lease_until, lease_owner, delivered_at, quarantined_at) | I | — |
| inbox (PA-02, global) | — | S, I | S, I | — |
| context_items (PA-04) | S, I | S, I | S | — |
| provenance_edges (PA-04) | S, I | S, I | — | — |
| context_snapshots (PA-04) | S | S, I, U(invalidated_at) | — | — |
| sink_policies (PA-04) | S, I | S | S | — |
| release_grants (PA-04) | S, I | S, U(consumed_at, revision) | S, U(consumed_at, revision) | — |
| sandbox_profiles (PA-08, global) | — | — | S | S, I |
| sandbox_leases (PA-08) | — | — | S | S, I, U(state, expires_at, generation, last_heartbeat, workspace_ref, updated_at) |
| sandbox_events (PA-08) | — | — | S | S, I |
| run_steps (PA-02), W0-03 addition | — | — | S (verify committed response) | — |
| capability_manifests (PA-05) | S, I, U(enabled) | — | S | — |
| manifest_reviews (PA-05) | S, I | — | S | — |
| bot_capabilities (PA-05) | S, I, U(version, scope, revision, updated_at) | — | S | — |
| capability_leases (PA-05) | — | — | S, I, U(revoked_at) | — |
| actions (PA-06) | S, U(state, revision, reason_code, evidence_ref, external_ref, updated_at) | — | S, I, U(state, revision, attempt_count, latest_attempt_id, evidence_ref, external_ref, reason_code, updated_at) | — |
| action_attempts (PA-06) | S | — | S, I, U(state, external_request_started_at, provider_key_expires_at, finished_at, external_ref, error_class) | — |
| reconciliation_observations (PA-06) | S, I | — | S, I | — |
| approvals (PA-07) | S, U(state, revision, decided_at, decided_by, decision_method, session_id, assertion_digest, challenge_id, reason_code) | — | S, I, U(state, revision, consumed_at, reason_code) | — |
| webauthn_challenges (PA-07) | S, I, U(used_at) | — | — | — |
| rules (PA-07) | S, I, U(enabled) | — | S | — |
| drafts (PA-07) | S, I, U(action_id, latest_revision, state, revision, updated_at) | — | S | — |
| draft_revisions (PA-07) | S, I | — | S | — |
| audit_log (PA-18) | I, S(owner_id, seq, row_hash) | — | I, S(owner_id, seq, row_hash) | — |
| audit_head (PA-18) | S, I, U(seq, hash, updated_at) | — | S, I, U(seq, hash, updated_at) | — |
| function `pa_fence_share()` (PA-20 helper, SECURITY DEFINER) | EXECUTE | — | EXECUTE | — |

Secret-material rule (PA-01-A04 "worker secret reads"): `passkeys` and `auth_sessions` are API-only; worker/broker/supervisor have no privilege on them (table-level denial), and worker reads only four non-profile `users` columns (column-level). No secret-version tables exist yet; PA-11 (M08) adds broker-only ciphertext grants.

## M04 role decisions (W0-03)

- **Worker: no M04 privilege at all.** The worker reaches the ledger only through the broker's `ActionPort` (PersistProposals / Decision); it cannot read or write manifests, actions, attempts, leases, approvals, challenges, rules, drafts or audit, and cannot call `pa_fence_share()`. It therefore cannot consume an approval or claim an action directly (PA-05-A06, PA-07-A04).
- **Broker:** sole creator of actions, attempts, leases and approval *requests*; sole consumer of approvals (claim transaction); records outcomes, observations and the expiry / stale-fence revocation sweeps. It cannot approve or deny (trigger), cannot create challenges (no grant) and cannot move `awaiting_approval -> authorized` (trigger).
- **API:** registers/reviews/enables manifests and binds bots (owner-local configuration, G0 synthetic only), creates challenges and records owner allow/deny decisions (`awaiting_approval -> authorized/denied`), cancels, and records owner manual observations for `manual_review`. It cannot create actions/attempts/leases, cannot consume an approval (no `consumed_at` grant + trigger) and cannot move an action to `dispatching` (trigger).
- **Trigger-enforced transition roles** (`pa_actions_guard`, `pa_approvals_guard`, `pa_action_attempts_guard`, using `pa_acting_as(role)` = membership of the session user): grants restrict columns, triggers restrict which role may make which state transition, for every role including the owner.
- **Fence lock:** row locks need UPDATE privilege, which only `pa_supervisor` holds on `system_state`. `pa_fence_share()` (SECURITY DEFINER, `search_path = pa, pg_catalog`, EXECUTE only to `pa_api`/`pa_broker`, revoked from PUBLIC) returns the fence and holds `FOR SHARE` on the singleton until the caller's transaction ends, so a supervisor halt serializes before or after a claim/decision (`TestPA06_FenceLockSerializesHalt` + negative control). It grants no write ability.
- **Audit:** appenders can insert rows and advance the head (FOR UPDATE needs UPDATE) but cannot read back payload columns or modify rows; `pa_backup` reads everything.

## Immutability (defence in depth)

Column grants stop runtime roles; triggers stop every role, including the owner and superuser, SQLSTATE `23000`:

- Append-only (no UPDATE/DELETE): `policy_decisions`, `bot_revisions`, `context_items`, `provenance_edges`, `inbox`.
- `policy_revisions`: body (id, owner, version, digest, policy_ref) immutable; state only draft→active→retired or draft→retired; no delete; one active per owner (partial unique index).
- `artifact_blobs` digest/size/storage_key, `artifacts` content identity (owner, blob, run, media type, labels, sources, lineage) immutable.
- `context_snapshots` frozen except a one-time `invalidated_at`.
- `release_grants` immutable; `consumed_at` set exactly once with `revision + 1`.
- `sandbox_profiles` rows immutable except `enabled`; `sandbox_leases` identity, fence, profile, digest and quota immutable, `generation` strictly increases, state transitions only provisioning→active/stopping/expired/failed, active→stopping/expired/failed, stopping→stopped/expired/failed, terminal rows immutable, no delete; `sandbox_events` append-only (00008, W0-04).
- M04 (00005-00007, W0-03): `capability_manifests` immutable except `enabled`, enabling requires an approved review of the exact `manifest_digest`, never deleted, credential capabilities cannot be enabled; `manifest_reviews` append-only and must pin the stored digest; `actions` identity/canonical bytes/authorization immutable (`digest = sha256(canonical)` CHECK), revision +1 per update, transitions per the PA-06 state machine with role checks, final states immutable, `retry_authorized` forbidden (`actions_retry_disabled`), never deleted; `action_attempts` broker-only, insert must match the authorized action (digest, fence, attempt number, approval revision), evidence set once, one active attempt per action, one attempt per approval; `capability_leases` immutable, `revoked_at` once, one per action, TTL <= 15 min; `reconciliation_observations`, `draft_revisions`, `audit_log` append-only; `approvals` body/decision immutable, transitions with role checks, one live approval per action; `webauthn_challenges` single use (`used_at` once), <= 5 min, purpose-bound; `rules` immutable except `enabled`, standing allow cannot be enabled; `audit_head` advances by exactly one and must name the latest row hash.
- `system_state`: singleton, `halted AND mutation_enabled` impossible, generations never decrease, revision advances by exactly 1, no delete. Initial row: halted, mutations disabled, fence {restore_epoch 0, halt_generation 0}, revision 1.

## Global (owner-exempt) tables

`artifact_blobs` (content addressed; a blob grants no access — access only through an owner `artifacts` row), `system_state`, `restore_epochs`, `feature_gates` (system release gates keyed by name, per PA-01 schema), `sandbox_profiles` (fixed host template revisions, W0-04) and `inbox` (consumer dedupe metadata). `users` is the owner root (`owner_id = id`). Every other table has `owner_id NOT NULL`, `UNIQUE (owner_id, id)` and composite owner FKs.

## Schema decisions where specs were ambiguous

| Decision | Reason |
|---|---|
| `run_steps.step_no` / `context_snapshots.step_no` CHECK `>= 1` (PA-02 text says `>= 0`) | `contracts.StepKey` is 1-based; safer restriction so an unset step never aliases step one. Flag for PA-02 owner. |
| `pa_id` domain also requires RFC 9562 variant and version 4/7 | Same rule as `contracts.UUID.Validate`; asserted by `TestPA01_A01_DBIdentifierParity`. |
| `pa_digest` rejects the all-zero digest | Same as `contracts.Digest.Validate`. |
| Go-backed enums as domains `pa_enum_*` (integrity, confidentiality, residency, authority, effect, auth_method); other state enums inline CHECKs with values chosen here (users/sessions/bots/run/step status) | Parity with Go is asserted by `TestPA01_A01_DBEnumParity`; non-Go state sets are W0-01c proposals for the owning PA. |
| Open-ended codes (`kind`, `reason_code`, `purpose`, `sink_kind`, `transform`, `subject_type`, `event_type`) use `pa_ident` format CHECK, not an enum | Specs do not fix the value sets; unknown values carry no authority (deny-first in policy code). |
| Added `owner_id` to `auth_sessions`, `passkeys`, `run_steps`, `artifact_refs`, `context_snapshots`, `provenance_edges`, `outbox` | contracts.md requires owner_id + composite FK on every owner-scoped row. |
| Added `auth_sessions.auth_method/uv_verified`, `outbox.event_id/schema_version/correlation_id/restore_epoch/halt_generation/quarantined_at`, `policy_revisions.retired_at`, `context_snapshots.invalidated_at` | Needed to materialise `contracts.AuthContext`, the event envelope, PA-20 stale-outbox quarantine and snapshot invalidation. |
| `sandbox_profiles` key `(id, revision)` (PA-08 text: `id` PK) and lease FK on `(profile_id, profile_revision, domain, template_digest)`; `sandbox_leases.quota`/`ttl_ms` added; enabled auth profile and online code profile forbidden by CHECK | Safer restriction (W0-04): a lease pins the exact template digest and domain; auth stays disabled until G4; private code offline from creation. Flag for PA-08 owner. |
| `policy_revisions.policy_ref` NOT NULL with FK added in M02 via NOT VALID + VALIDATE | Body must exist; a dangling pre-upgrade ref aborts M02 (`TestW0_01c_UpgradeDanglingRefFailsClosed`). |
| `bots.active_revision` FK deferrable initially deferred | Circular with `bot_revisions.bot_id`; bot and first revision commit together. |
| `release_grants.max_label` is a confidentiality level and CHECK `<> 'restricted'` | "no override of restricted credential"; full label match is FlowGuard logic. |
| `context_items`: non-`data` authority requires untainted system_controlled/owner_confirmed integrity | INV-01 derived/untrusted data never gains instruction authority. |
| `policy_decisions.policy_revision` NULL only with `effect = 'deny'` | "unavailable current policy denies". |
| `restore_epochs.epoch >= 1`; epoch 0 = genesis with no row, no FK from `system_state` | Witness is independent of the DB (PA-20-A05). |
| Lineage cycles longer than a self-loop | Not enforceable by a CHECK; PA-04 insert protocol (owner graph lock + reachability) must prevent them (AUD-04-T1, later slice). |

## Deferred FKs (columns nullable now, FK added when the target exists)

| Column | Target | Stage |
|---|---|---|
| capability_manifests.account_id, actions.account_id, capability_leases.account_id, rules.account_id | PA-10 accounts | M06 |
| capability_manifests.input_policy_id/output_policy_id | PA-04 sink/output policy linkage | later slice |
| bot_revisions.model_policy_revision, context_snapshots.model_policy_revision | PA-03 model policy revisions | M05 |
| feature_gates.evidence_ref, policy_decisions.evidence_ref | PA-19 evidence records | M05 |
| sink_policies.target_id, release_grants.target_id/account_id | PA-10 targets/accounts | M06 |
| artifacts.lineage_ref | PA-04 lineage record (typed, app-validated) | M03+ |

Added in these stages once targets existed: `sessions.bot_id → bots` and `policy_revisions.policy_ref → artifacts` (M02); `artifacts.run_id → runs` and `policy_decisions.run_id → runs` (M03); `policy_decisions(owner_id, capability_id, capability_version) → capability_manifests` (new nullable `capability_version` column + pair CHECK), `release_grants.authorization_action_id → actions`, `bot_revisions.approval_action_id → actions` (M04, 00005); circular `actions.latest_attempt_id/evidence_ref → action_attempts/reconciliation_observations` (00005) and `action_attempts.authorization_id → approvals` (00006), all NOT VALID then VALIDATE. `release_grants.authorization_action_id` stays nullable until its gate (PA-04 release flow, W0-05).

## Down migrations

Every Down section is DEV ONLY and refuses to run when its stage's tables hold rows. Production recovery is forward fix or fenced restore ([recovery runbook](../runbooks/recovery.md)); never a blind down with live data.

## W0-02 usage notes

W0-02 added no grants. Runtime use of the existing matrix: `pa_api` creates root runs and their `run.start` outbox event in one transaction and records cancellation (`runs.status/cancel_requested_at/revision` + `run.cancel` event); `pa_worker` runs the outbox dispatcher (SKIP LOCKED lease columns, `delivered_at`, `quarantined_at`), the workflow activities (`runs` status/terminal_reason, `run_steps`, `artifact_blobs`/`artifacts` for context and response refs, `inbox`) and reads `system_state`. Integration tests open or move the fence only through a `pa_supervisor` login (`UPDATE system_state ... revision = revision + 1`), the same CAS path a supervisor halt/resume uses; no production code path bypasses the fence check, and the system still installs halted.
