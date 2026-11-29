-- M05 (W0-04) — PA-08 sandbox supervisor: fixed profiles, durable leases and lease events.
--
-- Owners (docs/architecture/migrations.md stage M05):
--   PA-08: sandbox_profiles (GLOBAL: host infrastructure metadata of fixed
--          root-owned templates, exempt from owner scope), sandbox_leases,
--          sandbox_events
--
-- Version 00008: versions 00004-00007 are reserved for other Phase 0 work
-- items (M04/M05 owners); this file depends only on 00001-00003 (users,
-- runs, artifacts, system_state) and may be applied before them.
--
-- Deferred references (nullable, no FK yet):
--   sandbox_leases.account_id -> PA-10 accounts (M06). The auth domain is
--   additionally impossible in this stage: sandbox_profiles CHECK forbids an
--   enabled auth profile until the G4 migration (PA-09/PA-11, M08) replaces it.
--
-- Safer restrictions relative to the PA-08 schema text (recorded in
-- docs/architecture/migration-inventory.md):
--   * sandbox_profiles key is (id, revision), rows immutable except enabled,
--     so every lease pins an exact profile revision AND template digest
--     (composite FK including domain and template_digest).
--   * code profiles must be network_policy_ref = 'none' (private code offline
--     from creation); auth profiles cannot be enabled.
--   * sandbox_leases also records quota and ttl_ms (needed to audit the
--     narrowed quota and the heartbeat extension); generation is the CAS
--     counter and strictly increases; terminal states are immutable.
--   * lease insertion is bound to the DB fence by the supervisor's single
--     INSERT ... SELECT FROM system_state FOR SHARE statement (not by schema).
--
-- The DB is a mirror for audit/broker reads; the supervisor's local journal
-- is the authority for the hard TTL (PA-08), so a lagging DB row may show a
-- non-terminal state for an already-killed sandbox until it is re-synced.

-- +goose Up

-- +goose StatementBegin
CREATE FUNCTION pa_sandbox_quota_valid(q jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    k text;
    v jsonb;
    maxima constant jsonb := '{"cpu_millis": 4000, "memory_bytes": 2147483648, "pids": 512,
        "disk_bytes": 209715200, "output_bytes": 8388608, "wall_seconds": 900}';
BEGIN
    IF q IS NULL OR jsonb_typeof(q) <> 'object' THEN
        RETURN false;
    END IF;
    IF (SELECT array_agg(x ORDER BY x) FROM jsonb_object_keys(q) x)
       IS DISTINCT FROM (SELECT array_agg(x ORDER BY x) FROM jsonb_object_keys(maxima) x) THEN
        RETURN false;
    END IF;
    FOR k IN SELECT jsonb_object_keys(maxima) LOOP
        v := q -> k;
        IF jsonb_typeof(v) <> 'number' THEN
            RETURN false;
        END IF;
        IF (v #>> '{}')::numeric <> trunc((v #>> '{}')::numeric)
           OR (v #>> '{}')::numeric < 1
           OR (v #>> '{}')::numeric > (maxima ->> k)::numeric THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END
$$;
-- +goose StatementEnd

-- sandbox_profiles: GLOBAL. One row per fixed template revision, registered
-- by the root-owned supervisor from its pinned template digests.
CREATE TABLE sandbox_profiles (
    id                 pa_ident    NOT NULL,
    revision           pa_revision NOT NULL,
    template_digest    pa_digest   NOT NULL,
    domain             text        NOT NULL CHECK (domain IN ('research', 'code', 'auth')),
    network_policy_ref pa_ident    NOT NULL CHECK (network_policy_ref IN ('none', 'egress_get_head')),
    quota              jsonb       NOT NULL CHECK (pa_sandbox_quota_valid(quota)),
    enabled            boolean     NOT NULL DEFAULT false,
    created_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id, revision),
    UNIQUE (id, revision, domain, template_digest),
    CHECK (domain <> 'auth' OR NOT enabled),
    CHECK (domain <> 'code' OR network_policy_ref = 'none')
);

-- +goose StatementBegin
CREATE FUNCTION pa_sandbox_profiles_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR (to_jsonb(NEW) - 'enabled') <> (to_jsonb(OLD) - 'enabled') THEN
        RAISE EXCEPTION 'sandbox profile revisions are immutable (only enabled may change)'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER sandbox_profiles_guard BEFORE UPDATE OR DELETE ON sandbox_profiles
    FOR EACH ROW EXECUTE FUNCTION pa_sandbox_profiles_guard();

CREATE TABLE sandbox_leases (
    id               pa_id         PRIMARY KEY,
    owner_id         pa_id         NOT NULL REFERENCES users (id),
    run_id           pa_id         NOT NULL,
    profile_id       pa_ident      NOT NULL,
    profile_revision pa_revision   NOT NULL,
    domain           text          NOT NULL CHECK (domain IN ('research', 'code', 'auth')),
    account_id       pa_id         NULL, -- TODO(M06, PA-10): composite FK -> accounts
    template_digest  pa_digest     NOT NULL,
    sandbox_instance text          NOT NULL UNIQUE
                                   CHECK (sandbox_instance ~ '^pa-sbx-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    state            text          NOT NULL CHECK (state IN ('provisioning', 'active', 'stopping', 'stopped', 'expired', 'failed')),
    quota            jsonb         NOT NULL CHECK (pa_sandbox_quota_valid(quota)),
    ttl_ms           bigint        NOT NULL CHECK (ttl_ms > 0),
    expires_at       timestamptz   NOT NULL,
    deadline         timestamptz   NOT NULL,
    generation       pa_revision   NOT NULL,
    restore_epoch    pa_generation NOT NULL,
    halt_generation  pa_generation NOT NULL,
    last_heartbeat   timestamptz   NOT NULL,
    workspace_ref    pa_id         NULL,
    created_at       timestamptz   NOT NULL DEFAULT now(),
    updated_at       timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (profile_id, profile_revision, domain, template_digest)
        REFERENCES sandbox_profiles (id, revision, domain, template_digest),
    FOREIGN KEY (owner_id, workspace_ref) REFERENCES artifacts (owner_id, id),
    CHECK (expires_at <= deadline),
    -- Credentials only in the (not yet enabled) auth domain (INV-02).
    CHECK ((domain = 'auth') = (account_id IS NOT NULL))
);
-- At most one live authenticated lease per owner/account (PA-08).
CREATE UNIQUE INDEX sandbox_leases_one_live_auth ON sandbox_leases (owner_id, account_id)
    WHERE domain = 'auth' AND state IN ('provisioning', 'active', 'stopping');
CREATE INDEX sandbox_leases_live ON sandbox_leases (expires_at)
    WHERE state IN ('provisioning', 'active', 'stopping');

-- +goose StatementBegin
CREATE FUNCTION pa_sandbox_leases_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    mutable constant text[] := ARRAY['state', 'expires_at', 'generation', 'last_heartbeat', 'workspace_ref', 'updated_at'];
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'sandbox leases are retained'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (to_jsonb(NEW) - mutable) <> (to_jsonb(OLD) - mutable) THEN
        RAISE EXCEPTION 'sandbox lease identity, fence, profile and quota are immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.generation <= OLD.generation THEN
        RAISE EXCEPTION 'sandbox lease generation must increase'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IN ('stopped', 'expired', 'failed') THEN
        RAISE EXCEPTION 'terminal sandbox lease is immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> OLD.state AND NOT (
           (OLD.state = 'provisioning' AND NEW.state IN ('active', 'stopping', 'expired', 'failed'))
        OR (OLD.state = 'active' AND NEW.state IN ('stopping', 'expired', 'failed'))
        OR (OLD.state = 'stopping' AND NEW.state IN ('stopped', 'expired', 'failed'))) THEN
        RAISE EXCEPTION 'illegal sandbox lease transition % -> %', OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state = OLD.state AND NEW.expires_at < OLD.expires_at AND NEW.state = 'active' THEN
        RAISE EXCEPTION 'active lease expiry cannot move backwards'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER sandbox_leases_guard BEFORE UPDATE OR DELETE ON sandbox_leases
    FOR EACH ROW EXECUTE FUNCTION pa_sandbox_leases_guard();

-- sandbox_events: append-only lifecycle evidence, one row per mirrored
-- lease generation.
CREATE TABLE sandbox_events (
    id           pa_id       PRIMARY KEY,
    owner_id     pa_id       NOT NULL,
    lease_id     pa_id       NOT NULL,
    type         text        NOT NULL CHECK (type IN ('provisioning', 'active', 'renewed', 'stopping', 'stopped', 'expired', 'failed')),
    reason_code  pa_ident    NOT NULL,
    generation   pa_revision NOT NULL,
    at           timestamptz NOT NULL DEFAULT now(),
    evidence_ref pa_id       NULL,
    UNIQUE (owner_id, id),
    UNIQUE (lease_id, generation),
    FOREIGN KEY (owner_id, lease_id) REFERENCES sandbox_leases (owner_id, id),
    FOREIGN KEY (owner_id, evidence_ref) REFERENCES artifacts (owner_id, id)
);
CREATE TRIGGER sandbox_events_append_only BEFORE UPDATE OR DELETE ON sandbox_events
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md)
------------------------------------------------------------------------------
GRANT SELECT, INSERT ON sandbox_profiles TO pa_supervisor;
GRANT SELECT ON sandbox_profiles TO pa_broker;
GRANT SELECT, INSERT ON sandbox_leases TO pa_supervisor;
GRANT UPDATE (state, expires_at, generation, last_heartbeat, workspace_ref, updated_at) ON sandbox_leases TO pa_supervisor;
GRANT SELECT ON sandbox_leases TO pa_broker;
GRANT SELECT, INSERT ON sandbox_events TO pa_supervisor;
GRANT SELECT ON sandbox_events TO pa_broker;
GRANT SELECT ON sandbox_profiles, sandbox_leases, sandbox_events TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when M05 sandbox tables hold data.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sandbox_profiles) OR EXISTS (SELECT 1 FROM sandbox_leases)
       OR EXISTS (SELECT 1 FROM sandbox_events) THEN
        RAISE EXCEPTION 'refusing M05 sandbox down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE sandbox_events;
DROP TABLE sandbox_leases;
DROP FUNCTION pa_sandbox_leases_guard();
DROP TABLE sandbox_profiles;
DROP FUNCTION pa_sandbox_profiles_guard();
DROP FUNCTION pa_sandbox_quota_valid(jsonb);
