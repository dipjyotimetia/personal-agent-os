-- M01 (W0-01c) — base identity, policy/gates and halt fence.
--
-- Owners (docs/architecture/migrations.md stage M01):
--   PA-16: users, passkeys, auth_sessions, sessions (chat base)
--   PA-01: policy_revisions, feature_gates, policy_decisions; shared domains
--          and helper functions used by later stages
--   PA-20: system_state (singleton, initialized HALTED), restore_epochs
--
-- Prerequisite: migrations/bootstrap/roles.sql applied by an administrator.
-- Runs as pa_migrator (internal/store.Migrate issues SET ROLE pa_migrator).
--
-- Conventions (contracts.md "Persistence and state"): IDs are uuid generated
-- by the application (no DB default) and must be RFC 9562 v4/v7, non-nil
-- (domain pa_id, same rule as contracts.UUID.Validate); timestamps
-- timestamptz; revisions bigint >= 1; digests bytea SHA-256 (32 bytes,
-- non-zero, same as contracts.Digest.Validate); enums text CHECK with exactly
-- the internal/contracts values (domains pa_enum_*; parity is asserted by
-- test/integration TestPA01_A01_DBEnumParity). Every owner-scoped table has
-- owner_id NOT NULL, UNIQUE(owner_id,id) and composite FKs that include
-- owner_id. Global tables are marked GLOBAL (exempt) below.
--
-- Deferred references (columns exist, nullable, NO FK yet; added when the
-- target table exists):
--   policy_revisions.policy_ref      -> artifacts            (M02, this map)
--   sessions.bot_id                  -> bots                 (M02)
--   policy_decisions.run_id          -> runs                 (M03)
--   policy_decisions.capability_id   -> capability_manifests (M04, PA-05)
--   policy_decisions.evidence_ref, feature_gates.evidence_ref
--                                    -> PA-19 gate evidence  (M05)

-- +goose Up

-- +goose StatementBegin
DO $$
DECLARE
    r text;
BEGIN
    IF current_user <> 'pa_migrator' THEN
        RAISE EXCEPTION 'migrations must run as pa_migrator, not %', current_user;
    END IF;
    FOREACH r IN ARRAY ARRAY['pa_api','pa_worker','pa_broker','pa_supervisor','pa_backup'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            RAISE EXCEPTION 'role % missing: apply migrations/bootstrap/roles.sql first', r;
        END IF;
        IF pg_has_role(r, 'pa_migrator', 'MEMBER') THEN
            RAISE EXCEPTION 'runtime role % must not be a member of pa_migrator', r;
        END IF;
    END LOOP;
    IF current_schema() IS DISTINCT FROM 'pa' THEN
        RAISE EXCEPTION 'search_path must select schema pa, got %', current_schema();
    END IF;
END
$$;
-- +goose StatementEnd

-- Shared scalar domains (PA-01; reused by every later stage).
CREATE DOMAIN pa_id AS uuid
    CHECK (VALUE <> '00000000-0000-0000-0000-000000000000'
           AND substr(VALUE::text, 15, 1) IN ('4', '7')
           AND substr(VALUE::text, 20, 1) IN ('8', '9', 'a', 'b'));
CREATE DOMAIN pa_digest AS bytea
    CHECK (octet_length(VALUE) = 32 AND VALUE <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
CREATE DOMAIN pa_revision AS bigint CHECK (VALUE >= 1);
CREATE DOMAIN pa_generation AS bigint CHECK (VALUE >= 0);
-- Lower-case identifier for open-ended codes (kind, reason_code, purpose ...)
-- whose value sets are not yet fixed by a spec. Unknown values carry no
-- authority: policy is deny-first on anything it does not recognise.
CREATE DOMAIN pa_ident AS text CHECK (VALUE ~ '^[a-z][a-z0-9_.]{0,62}$');

-- Enum domains: exactly the internal/contracts value sets.
CREATE DOMAIN pa_enum_integrity AS text
    CHECK (VALUE IN ('untrusted', 'derived', 'owner_confirmed', 'system_controlled'));
CREATE DOMAIN pa_enum_confidentiality AS text
    CHECK (VALUE IN ('public', 'personal', 'confidential', 'restricted'));
CREATE DOMAIN pa_enum_residency AS text
    CHECK (VALUE IN ('hosted_allowed', 'local_only'));
CREATE DOMAIN pa_enum_authority AS text
    CHECK (VALUE IN ('policy', 'owner_instruction', 'approved_skill', 'data'));
CREATE DOMAIN pa_enum_effect AS text
    CHECK (VALUE IN ('deny', 'ask', 'allow'));
CREATE DOMAIN pa_enum_auth_method AS text
    CHECK (VALUE IN ('passkey', 'setup_token', 'offline_recovery', 'host_local', 'linked_channel'));

-- contracts.LabelEnvelope as jsonb: exactly the Go JSON keys, valid enums,
-- source_ids an array of strings, and untrusted => tainted (same rules as
-- LabelEnvelope.Validate; per-element UUID validity and duplicate source IDs
-- are validated by the application decoder).
-- +goose StatementBegin
CREATE FUNCTION pa_labels_valid(l jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    -- COALESCE: a missing key yields NULL, which a CHECK would accept.
    SELECT COALESCE(jsonb_typeof(l) = 'object'
       AND (l - ARRAY['integrity', 'confidentiality', 'residency', 'source_ids', 'tainted']) = '{}'::jsonb
       AND (l ->> 'integrity')::pa_enum_integrity IS NOT NULL
       AND (l ->> 'confidentiality')::pa_enum_confidentiality IS NOT NULL
       AND (l ->> 'residency')::pa_enum_residency IS NOT NULL
       AND jsonb_typeof(l -> 'tainted') = 'boolean'
       AND jsonb_typeof(l -> 'source_ids') IN ('array', 'null')
       AND (jsonb_typeof(l -> 'source_ids') = 'null'
            OR NOT jsonb_path_exists(l, 'strict $.source_ids[*] ? (@.type() != "string")'))
       AND (l ->> 'integrity' <> 'untrusted' OR (l -> 'tainted') = 'true'::jsonb), false)
$$;
-- +goose StatementEnd

-- Append-only rows: reject UPDATE and DELETE for every role, including the
-- table owner (TRUNCATE is not granted to any runtime role).
-- +goose StatementBegin
CREATE FUNCTION pa_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only (% rejected)', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;
-- +goose StatementEnd

------------------------------------------------------------------------------
-- PA-16 identity base
------------------------------------------------------------------------------

-- users: the owner root. owner_id = id so that every owner-scoped table can
-- use the uniform composite FK (owner_id, x) -> users(owner_id, id).
CREATE TABLE users (
    id           pa_id       PRIMARY KEY,
    owner_id     pa_id       NOT NULL CHECK (owner_id = id),
    display_name text        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 200),
    timezone     text        NOT NULL CHECK (char_length(timezone) BETWEEN 1 AND 64),
    state        text        NOT NULL CHECK (state IN ('active', 'disabled')),
    revision     pa_revision NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id)
);

-- passkeys: WebAuthn credential material (restricted: API only).
CREATE TABLE passkeys (
    id              pa_id       PRIMARY KEY,
    owner_id        pa_id       NOT NULL,
    user_id         pa_id       NOT NULL,
    credential_id   bytea       NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 16 AND 1023),
    public_key      bytea       NOT NULL CHECK (octet_length(public_key) BETWEEN 1 AND 4096),
    sign_count      bigint      NOT NULL CHECK (sign_count >= 0),
    backup_eligible boolean     NOT NULL,
    backup_state    boolean     NOT NULL,
    transports      jsonb       NOT NULL CHECK (jsonb_typeof(transports) = 'array'),
    label           text        NOT NULL CHECK (char_length(label) BETWEEN 1 AND 100),
    created_at      timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz NULL,
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, user_id) REFERENCES users (owner_id, id),
    -- WebAuthn: backup state requires backup eligibility.
    CHECK (backup_eligible OR NOT backup_state)
);

-- auth_sessions: authenticated browser sessions (restricted: API only).
-- token_hash/csrf_binding are SHA-256 of secrets, never the secrets.
CREATE TABLE auth_sessions (
    id           pa_id               PRIMARY KEY,
    owner_id     pa_id               NOT NULL,
    user_id      pa_id               NOT NULL,
    token_hash   pa_digest           NOT NULL UNIQUE,
    csrf_binding pa_digest           NOT NULL,
    auth_method  pa_enum_auth_method NOT NULL,
    uv_verified  boolean             NOT NULL,
    auth_time    timestamptz         NOT NULL,
    expires_at   timestamptz         NOT NULL,
    last_seen_at timestamptz         NOT NULL,
    revoked_at   timestamptz         NULL,
    created_at   timestamptz         NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, user_id) REFERENCES users (owner_id, id),
    CHECK (expires_at > auth_time),
    CHECK (last_seen_at >= auth_time)
);

-- sessions: chat sessions (PA-16 "sessions" = chat; auth is auth_sessions).
-- bot_id composite FK to bots is added in M02.
CREATE TABLE sessions (
    id         pa_id       PRIMARY KEY,
    owner_id   pa_id       NOT NULL REFERENCES users (id),
    bot_id     pa_id       NULL,
    title      text        NOT NULL CHECK (char_length(title) <= 200),
    state      text        NOT NULL CHECK (state IN ('active', 'archived')),
    revision   pa_revision NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id)
);

------------------------------------------------------------------------------
-- PA-01 policy and gates
------------------------------------------------------------------------------

-- policy_revisions: immutable body (id, owner_id, version, digest,
-- policy_ref); only state/activated_at/retired_at move, forward only.
-- policy_ref -> artifacts composite FK added in M02 (validated).
CREATE TABLE policy_revisions (
    id           pa_id       PRIMARY KEY,
    owner_id     pa_id       NOT NULL REFERENCES users (id),
    version      pa_revision NOT NULL,
    digest       pa_digest   NOT NULL,
    policy_ref   pa_id       NOT NULL,
    state        text        NOT NULL CHECK (state IN ('draft', 'active', 'retired')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz NULL,
    retired_at   timestamptz NULL,
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, version),
    CHECK (state = 'draft' OR activated_at IS NOT NULL OR state = 'retired'),
    CHECK ((state = 'retired') = (retired_at IS NOT NULL))
);
-- At most one active policy revision per owner (PA-01-A03).
CREATE UNIQUE INDEX policy_revisions_one_active ON policy_revisions (owner_id) WHERE state = 'active';

-- +goose StatementBegin
CREATE FUNCTION pa_policy_revisions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'policy_revisions rows are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.id <> OLD.id OR NEW.owner_id <> OLD.owner_id OR NEW.version <> OLD.version
       OR NEW.digest <> OLD.digest OR NEW.policy_ref <> OLD.policy_ref OR NEW.created_at <> OLD.created_at
       OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
       OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS DISTINCT FROM OLD.retired_at) THEN
        RAISE EXCEPTION 'policy revision body is immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT ((OLD.state = NEW.state)
            OR (OLD.state = 'draft' AND NEW.state IN ('active', 'retired'))
            OR (OLD.state = 'active' AND NEW.state = 'retired')) THEN
        RAISE EXCEPTION 'policy revision state % -> % not allowed', OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER policy_revisions_guard BEFORE UPDATE OR DELETE ON policy_revisions
    FOR EACH ROW EXECUTE FUNCTION pa_policy_revisions_guard();

-- feature_gates: GLOBAL (exempt from owner scope): release gates are
-- host/system configuration keyed by gate name (PA-01 schema). Disabled by
-- default; enabling requires evidence, policy revision and build digest
-- (activation itself is a PA-07 privileged internal action, M04+; no runtime
-- role has UPDATE yet). Permanently-false gates are enforced here and must
-- equal contracts.PermanentlyDisabledGates() (asserted by test).
CREATE TABLE feature_gates (
    key             pa_ident    PRIMARY KEY,
    enabled         boolean     NOT NULL DEFAULT false,
    evidence_ref    pa_id       NULL,
    policy_revision pa_revision NULL,
    build_digest    pa_digest   NULL,
    revision        pa_revision NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT feature_gates_permanently_disabled
        CHECK (key NOT IN ('payment', 'bank', 'employer', 'password_manager_bulk', 'public_sharing') OR enabled = false),
    CHECK (NOT enabled OR (evidence_ref IS NOT NULL AND policy_revision IS NOT NULL AND build_digest IS NOT NULL))
);

-- policy_decisions: append-only safe metadata. A decision without a policy
-- revision (policy unavailable) can only be deny.
CREATE TABLE policy_decisions (
    id              pa_id          PRIMARY KEY,
    owner_id        pa_id          NOT NULL REFERENCES users (id),
    run_id          pa_id          NULL, -- TODO(M03): composite FK -> runs (added in 00003)
    capability_id   pa_id          NULL, -- TODO(M04, PA-05): composite FK -> capability_manifests
    effect          pa_enum_effect NOT NULL,
    reason_code     pa_ident       NOT NULL,
    policy_revision pa_revision    NULL,
    correlation_id  pa_id          NOT NULL,
    evidence_ref    pa_id          NULL, -- TODO(M05, PA-19): FK -> evidence records
    created_at      timestamptz    NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    CHECK (policy_revision IS NOT NULL OR effect = 'deny')
);
CREATE TRIGGER policy_decisions_append_only BEFORE UPDATE OR DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

------------------------------------------------------------------------------
-- PA-20 halt fence (GLOBAL, exempt from owner scope)
------------------------------------------------------------------------------

-- system_state: singleton; initialized halted with mutations disabled
-- (contracts.SystemState: halted && mutation_enabled is inconsistent).
-- Generations never decrease; every update advances revision by exactly 1.
-- NOTE: this row is not the independent witness (PA-20-A05); the witness
-- lives outside the DB.
CREATE TABLE system_state (
    singleton        boolean       PRIMARY KEY DEFAULT true CHECK (singleton),
    halted           boolean       NOT NULL,
    halt_generation  pa_generation NOT NULL,
    restore_epoch    pa_generation NOT NULL,
    mutation_enabled boolean       NOT NULL DEFAULT false,
    revision         pa_revision   NOT NULL,
    reason_code      pa_ident      NOT NULL,
    updated_at       timestamptz   NOT NULL DEFAULT now(),
    CHECK (NOT (halted AND mutation_enabled))
);

-- +goose StatementBegin
CREATE FUNCTION pa_system_state_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system_state singleton cannot be deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.halt_generation < OLD.halt_generation OR NEW.restore_epoch < OLD.restore_epoch
       OR NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'system_state fence must be monotonic and revision must advance by 1'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER system_state_guard BEFORE UPDATE OR DELETE ON system_state
    FOR EACH ROW EXECUTE FUNCTION pa_system_state_guard();

INSERT INTO system_state (singleton, halted, halt_generation, restore_epoch, mutation_enabled, revision, reason_code)
VALUES (true, true, 0, 0, false, 1, 'initial_install');

-- restore_epochs: one row per restore. Epoch 0 (system_state.restore_epoch
-- initial value) is the genesis install and has no row, so there is no FK
-- from system_state. Written only by controlled restore tooling (PA-20,
-- M05/M10), never by a runtime role.
CREATE TABLE restore_epochs (
    epoch                  pa_revision NOT NULL PRIMARY KEY,
    previous_epoch         pa_generation NOT NULL,
    witness_ref            pa_id       NOT NULL,
    source_manifest_digest pa_digest   NOT NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    approved_by            pa_id       NULL REFERENCES users (id),
    approved_at            timestamptz NULL,
    mode                   text        NOT NULL CHECK (mode IN ('isolated', 'read_only', 'mutation_enabled')),
    CHECK (previous_epoch < epoch),
    CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
    CHECK (mode <> 'mutation_enabled' OR approved_by IS NOT NULL)
);

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md). No DELETE/TRUNCATE/REFERENCES/
-- TRIGGER for any runtime role; no CREATE on the schema.
------------------------------------------------------------------------------
GRANT USAGE ON SCHEMA pa TO pa_api, pa_worker, pa_broker, pa_supervisor, pa_backup;

GRANT SELECT, INSERT ON users TO pa_api;
GRANT UPDATE (display_name, timezone, state, revision, updated_at) ON users TO pa_api;
GRANT SELECT (id, owner_id, timezone, state) ON users TO pa_worker;

GRANT SELECT, INSERT ON passkeys TO pa_api;
GRANT UPDATE (sign_count, backup_state, label, revoked_at) ON passkeys TO pa_api;

GRANT SELECT, INSERT ON auth_sessions TO pa_api;
GRANT UPDATE (last_seen_at, revoked_at) ON auth_sessions TO pa_api;

GRANT SELECT, INSERT ON sessions TO pa_api;
GRANT UPDATE (bot_id, title, state, revision, updated_at) ON sessions TO pa_api;
GRANT SELECT ON sessions TO pa_worker;

GRANT SELECT, INSERT ON policy_revisions TO pa_api;
GRANT UPDATE (state, activated_at, retired_at) ON policy_revisions TO pa_api;
GRANT SELECT ON policy_revisions TO pa_worker, pa_broker;

GRANT SELECT ON feature_gates TO pa_api, pa_worker, pa_broker, pa_supervisor;

GRANT SELECT, INSERT ON policy_decisions TO pa_api, pa_worker, pa_broker;

GRANT SELECT ON system_state TO pa_api, pa_worker, pa_broker, pa_supervisor;
GRANT UPDATE (halted, halt_generation, restore_epoch, mutation_enabled, revision, reason_code, updated_at)
    ON system_state TO pa_supervisor;
GRANT SELECT ON restore_epochs TO pa_api, pa_worker, pa_broker, pa_supervisor;

GRANT SELECT ON users, passkeys, auth_sessions, sessions, policy_revisions, feature_gates,
    policy_decisions, system_state, restore_epochs TO pa_backup;

-- +goose Down
-- DEV ONLY. Never run against a database holding real data: there is no
-- blind down migration with live data (migrations.md). Recovery from a bad
-- deployment is a forward fix or a fenced restore (PA-20). The guard below
-- refuses to drop any table that holds owner or restore rows.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users) OR EXISTS (SELECT 1 FROM restore_epochs)
       OR EXISTS (SELECT 1 FROM feature_gates) THEN
        RAISE EXCEPTION 'refusing M01 down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE restore_epochs;
DROP TABLE system_state;
DROP FUNCTION pa_system_state_guard();
DROP TABLE policy_decisions;
DROP TABLE feature_gates;
DROP TABLE policy_revisions;
DROP FUNCTION pa_policy_revisions_guard();
DROP TABLE sessions;
DROP TABLE auth_sessions;
DROP TABLE passkeys;
DROP TABLE users;
DROP FUNCTION pa_forbid_mutation();
DROP FUNCTION pa_labels_valid(jsonb);
DROP DOMAIN pa_enum_auth_method;
DROP DOMAIN pa_enum_effect;
DROP DOMAIN pa_enum_authority;
DROP DOMAIN pa_enum_residency;
DROP DOMAIN pa_enum_confidentiality;
DROP DOMAIN pa_enum_integrity;
DROP DOMAIN pa_ident;
DROP DOMAIN pa_generation;
DROP DOMAIN pa_revision;
DROP DOMAIN pa_digest;
DROP DOMAIN pa_id;
REVOKE USAGE ON SCHEMA pa FROM pa_api, pa_worker, pa_broker, pa_supervisor, pa_backup;
