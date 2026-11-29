-- M04 (W0-03b) — capability registry, action ledger, attempts and reconciliation.
--
-- Owners (docs/architecture/migrations.md stage M04):
--   PA-05: capability_manifests, manifest_reviews, bot_capabilities, capability_leases
--   PA-06: actions, action_attempts, reconciliation_observations
--   PA-20 (helper only): pa_fence_share() — SECURITY DEFINER row lock on the
--          system_state singleton for the claim/decision lock order
--          (system fence -> action -> approval -> audit head/outbox). Runtime
--          roles cannot SELECT ... FOR SHARE system_state themselves because
--          row locks require UPDATE privilege, which only pa_supervisor holds.
--
-- Version 00005: versions 00005-00007 are the M04 stage (W0-03); 00008 (M05
-- sandbox, W0-04) was merged first but depends only on 00001-00003. Goose
-- applies by version on a fresh database (1,2,3,5,6,7,8); a database that
-- already applied 00008 without 00005-00007 is refused by goose as "missing
-- migrations" (asserted by test/integration TestW0_03_MigrationOrder*).
--
-- Deferred FKs now possible and added here (NOT VALID, then VALIDATE):
--   policy_decisions(owner_id, capability_id, capability_version)
--        -> capability_manifests(owner_id, id, version)   (new nullable column capability_version)
--   release_grants(owner_id, authorization_action_id) -> actions(owner_id, id)
--   bot_revisions(owner_id, approval_action_id)        -> actions(owner_id, id)
-- Circular FKs inside this stage (added after both tables exist, NOT VALID
-- then VALIDATE):
--   actions(owner_id, id, latest_attempt_id) -> action_attempts(owner_id, action_id, id)
--   actions(owner_id, id, evidence_ref)      -> reconciliation_observations(owner_id, action_id, id)
-- action_attempts.authorization_id -> approvals is added in 00006 once
-- approvals exist.
-- Still deferred (nullable, no FK yet):
--   capability_manifests.account_id, actions.account_id, capability_leases.account_id -> PA-10 accounts (M06)
--   capability_manifests.input_policy_id/output_policy_id -> PA-04 sink policy linkage (later slice)
--
-- Safer restrictions relative to the PA-05/PA-06 schema text (recorded in
-- docs/architecture/migration-inventory.md):
--   * actions store the canonical encoding inline (canonical bytea, <= 64 KiB)
--     with CHECK digest = sha256(canonical): PA-17 blob storage does not exist
--     yet, and the DB itself guarantees the digest matches the bytes.
--   * fence captured as restore_epoch/halt_generation columns (not jsonb) on
--     actions, attempts and leases so constraints can compare them.
--   * retry is disabled: actions_retry_disabled forbids retry_authorized and
--     retry_class provider_idempotent is not an allowed value (PA-06 "off by
--     default"); a later ADR + migration enables it.
--   * one capability lease per action, one attempt per approval, at most one
--     dispatching attempt per action, state transitions and the roles allowed
--     to make them enforced by trigger (defence in depth under grants).

-- +goose Up

------------------------------------------------------------------------------
-- PA-20 fence lock helper
------------------------------------------------------------------------------

-- Returns the fence and holds a FOR SHARE row lock on the singleton until the
-- caller's transaction ends, so a concurrent supervisor halt/restore UPDATE
-- serializes strictly before or after the caller's claim/decision.
-- +goose StatementBegin
CREATE FUNCTION pa_fence_share()
RETURNS TABLE (halted boolean, mutation_enabled boolean, halt_generation bigint, restore_epoch bigint, revision bigint)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pa, pg_catalog AS $$
    SELECT s.halted, s.mutation_enabled, s.halt_generation, s.restore_epoch, s.revision
    FROM pa.system_state s WHERE s.singleton FOR SHARE
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION pa_fence_share() FROM PUBLIC;

-- True when the session user is a member of role r (superuser: always).
-- +goose StatementBegin
CREATE FUNCTION pa_acting_as(r text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT pg_has_role(current_user, r, 'MEMBER')
$$;
-- +goose StatementEnd

-- contracts.Target as jsonb: exactly the Go JSON keys and string values
-- (normal form itself is validated by contracts.Target.Validate in Go).
-- +goose StatementBegin
CREATE FUNCTION pa_target_shape_valid(t jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT COALESCE(jsonb_typeof(t) = 'object'
       AND (t - ARRAY['origin', 'path', 'method', 'operation', 'resource_id']) = '{}'::jsonb
       AND jsonb_typeof(t -> 'origin') = 'string' AND (t ->> 'origin') LIKE 'https://%'
       AND jsonb_typeof(t -> 'path') = 'string' AND (t ->> 'path') LIKE '/%'
       AND (t ->> 'method') IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
       AND jsonb_typeof(t -> 'operation') = 'string'
       AND (NOT (t ? 'resource_id') OR jsonb_typeof(t -> 'resource_id') = 'string')
       AND position('*' IN t::text) = 0, false)
$$;
-- +goose StatementEnd

------------------------------------------------------------------------------
-- PA-05 capability registry
------------------------------------------------------------------------------

-- capability_manifests: locally reviewed, immutable manifest revisions. Only
-- `enabled` moves; enabling requires an approved review of exactly this
-- manifest digest. Credential capabilities cannot be enabled before G4.
CREATE TABLE capability_manifests (
    id                       pa_id       NOT NULL,
    version                  pa_revision NOT NULL,
    owner_id                 pa_id       NOT NULL REFERENCES users (id),
    operation                pa_ident    NOT NULL,
    input_schema_ref         pa_id       NOT NULL,
    result_schema_ref        pa_id       NOT NULL,
    schema_digest            pa_digest   NOT NULL,
    manifest_digest          pa_digest   NOT NULL,
    account_id               pa_id       NULL, -- TODO(M06, PA-10): composite FK -> connector_accounts
    side_effect              text        NOT NULL CHECK (side_effect IN
                                 ('read', 'scratch', 'private_read', 'external_write', 'destructive', 'credential', 'config')),
    retry_class              text        NOT NULL CHECK (retry_class IN ('none', 'safe_read')),
    approval_floor           text        NOT NULL CHECK (approval_floor IN ('none', 'exact_approval', 'webauthn_uv')),
    allowed_targets          jsonb       NOT NULL CHECK (jsonb_typeof(allowed_targets) = 'array'
                                 AND jsonb_array_length(allowed_targets) BETWEEN 1 AND 16),
    input_policy_id          pa_id       NULL, -- TODO(PA-04): sink/input policy linkage
    output_policy_id         pa_id       NULL, -- TODO(PA-04): output policy linkage
    limits                   jsonb       NOT NULL CHECK (jsonb_typeof(limits) = 'object'),
    observation_contract_ref pa_id       NULL,
    adapter_version          text        NOT NULL CHECK (adapter_version ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    enabled                  boolean     NOT NULL DEFAULT false,
    created_at               timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id, version),
    UNIQUE (owner_id, id, version),
    FOREIGN KEY (owner_id, input_schema_ref) REFERENCES artifacts (owner_id, id),
    FOREIGN KEY (owner_id, result_schema_ref) REFERENCES artifacts (owner_id, id),
    FOREIGN KEY (owner_id, observation_contract_ref) REFERENCES artifacts (owner_id, id),
    -- Mutations, private release, credentials and config always need an approval floor.
    CHECK (side_effect IN ('read', 'scratch', 'private_read') OR approval_floor <> 'none'),
    CHECK (side_effect NOT IN ('destructive', 'credential', 'config') OR approval_floor = 'webauthn_uv'),
    CHECK (retry_class <> 'safe_read' OR side_effect IN ('read', 'scratch', 'private_read')),
    CONSTRAINT capability_manifests_no_credential_before_g4 CHECK (NOT (enabled AND side_effect = 'credential'))
);

CREATE TABLE manifest_reviews (
    id            pa_id       PRIMARY KEY,
    owner_id      pa_id       NOT NULL,
    capability_id pa_id       NOT NULL,
    version       pa_revision NOT NULL,
    reviewer_id   pa_id       NOT NULL,
    decision      text        NOT NULL CHECK (decision IN ('approved', 'rejected')),
    digest        pa_digest   NOT NULL,
    reviewed_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, capability_id, version) REFERENCES capability_manifests (owner_id, id, version),
    FOREIGN KEY (owner_id, reviewer_id) REFERENCES users (owner_id, id)
);
CREATE INDEX manifest_reviews_latest ON manifest_reviews (owner_id, capability_id, version, reviewed_at DESC);
CREATE TRIGGER manifest_reviews_append_only BEFORE UPDATE OR DELETE ON manifest_reviews
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- +goose StatementBegin
CREATE FUNCTION pa_manifest_reviews_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- A review pins the exact stored manifest digest; reviewing anything else is drift.
    IF NOT EXISTS (SELECT 1 FROM capability_manifests m WHERE m.owner_id = NEW.owner_id
                   AND m.id = NEW.capability_id AND m.version = NEW.version AND m.manifest_digest = NEW.digest) THEN
        RAISE EXCEPTION 'manifest review digest does not match the stored manifest'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER manifest_reviews_insert_guard BEFORE INSERT ON manifest_reviews
    FOR EACH ROW EXECUTE FUNCTION pa_manifest_reviews_insert_guard();

-- +goose StatementBegin
CREATE FUNCTION pa_capability_manifests_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'capability manifests are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (to_jsonb(NEW) - 'enabled') <> (to_jsonb(OLD) - 'enabled') THEN
        RAISE EXCEPTION 'capability manifest revision is immutable (new version required)'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.enabled AND NOT OLD.enabled THEN
        -- Latest review of this exact revision must approve this exact digest.
        IF NOT EXISTS (
            SELECT 1 FROM (SELECT r.decision, r.digest FROM manifest_reviews r
                           WHERE r.owner_id = NEW.owner_id AND r.capability_id = NEW.id AND r.version = NEW.version
                           ORDER BY r.reviewed_at DESC, r.id DESC LIMIT 1) latest
            WHERE latest.decision = 'approved' AND latest.digest = NEW.manifest_digest) THEN
            RAISE EXCEPTION 'capability manifest cannot be enabled without an approved review of its digest'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER capability_manifests_guard BEFORE UPDATE OR DELETE ON capability_manifests
    FOR EACH ROW EXECUTE FUNCTION pa_capability_manifests_guard();

-- bot_capabilities: which reviewed manifest revision a bot may propose, and
-- the bounded contracts.Scope (jsonb) it may use.
CREATE TABLE bot_capabilities (
    owner_id      pa_id       NOT NULL,
    bot_id        pa_id       NOT NULL,
    capability_id pa_id       NOT NULL,
    version       pa_revision NOT NULL,
    scope         jsonb       NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    revision      pa_revision NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (bot_id, capability_id),
    UNIQUE (owner_id, bot_id, capability_id),
    FOREIGN KEY (owner_id, bot_id) REFERENCES bots (owner_id, id),
    FOREIGN KEY (owner_id, capability_id, version) REFERENCES capability_manifests (owner_id, id, version)
);

------------------------------------------------------------------------------
-- PA-06 action ledger
------------------------------------------------------------------------------

CREATE TABLE actions (
    id                         pa_id         PRIMARY KEY,
    owner_id                   pa_id         NOT NULL,
    run_id                     pa_id         NOT NULL,
    step_no                    integer       NOT NULL CHECK (step_no >= 1),
    ordinal                    integer       NOT NULL CHECK (ordinal BETWEEN 0 AND 63),
    capability_id              pa_id         NOT NULL,
    tool_version               pa_revision   NOT NULL,
    account_id                 pa_id         NULL, -- TODO(M06, PA-10): composite FK -> accounts; NULL for internal/scratch
    operation                  pa_ident      NOT NULL,
    destination                jsonb         NOT NULL CHECK (pa_target_shape_valid(destination)),
    side_effect                text          NOT NULL,
    approval_floor             text          NOT NULL,
    retry_class                text          NOT NULL CHECK (retry_class IN ('none', 'safe_read')),
    retry_contract_ref         pa_id         NULL,
    proposal_ref               pa_id         NOT NULL,
    labels                     jsonb         NOT NULL CHECK (pa_labels_valid(labels)),
    canonical                  bytea         NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 65536),
    digest                     pa_digest     NOT NULL,
    canonical_encoding_version integer       NOT NULL CHECK (canonical_encoding_version = 1),
    idempotency_key            text          NOT NULL,
    state                      text          NOT NULL CHECK (state IN (
                                   'proposed', 'awaiting_approval', 'authorized', 'dispatching', 'confirmed', 'rejected',
                                   'unknown', 'manual_review', 'retry_authorized', 'denied', 'expired', 'cancelled')),
    revision                   pa_revision   NOT NULL,
    policy_revision            pa_revision   NOT NULL,
    restore_epoch              pa_generation NOT NULL,
    halt_generation            pa_generation NOT NULL,
    expires_at                 timestamptz   NOT NULL,
    authorization_revision     pa_revision   NOT NULL,
    attempt_count              integer       NOT NULL CHECK (attempt_count >= 0),
    latest_attempt_id          pa_id         NULL,
    evidence_ref               pa_id         NULL,
    external_ref               text          NULL CHECK (char_length(external_ref) BETWEEN 1 AND 200),
    reason_code                pa_ident      NULL,
    supersedes_id              pa_id         NULL,
    created_at                 timestamptz   NOT NULL DEFAULT now(),
    updated_at                 timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, id, digest),
    UNIQUE (run_id, step_no, ordinal),
    -- Provider idempotency key: stable per action, never a secret.
    UNIQUE (owner_id, idempotency_key),
    FOREIGN KEY (owner_id, run_id, step_no) REFERENCES run_steps (owner_id, run_id, step_no),
    FOREIGN KEY (owner_id, capability_id, tool_version) REFERENCES capability_manifests (owner_id, id, version),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    FOREIGN KEY (owner_id, proposal_ref) REFERENCES artifacts (owner_id, id),
    FOREIGN KEY (owner_id, retry_contract_ref) REFERENCES artifacts (owner_id, id),
    FOREIGN KEY (owner_id, supersedes_id) REFERENCES actions (owner_id, id),
    CHECK (digest = sha256(canonical)),
    CHECK (idempotency_key = 'pa-' || id::text),
    CHECK (expires_at > created_at),
    CHECK (supersedes_id IS NULL OR supersedes_id <> id),
    CHECK (side_effect IN ('read', 'scratch', 'private_read') OR approval_floor <> 'none'),
    CONSTRAINT actions_retry_disabled CHECK (state <> 'retry_authorized'),
    CHECK (state NOT IN ('confirmed', 'rejected') OR evidence_ref IS NOT NULL),
    CHECK (state NOT IN ('unknown', 'manual_review') OR (reason_code IS NOT NULL AND latest_attempt_id IS NOT NULL)),
    CHECK (state NOT IN ('dispatching', 'confirmed', 'rejected', 'unknown', 'manual_review')
           OR (attempt_count >= 1 AND latest_attempt_id IS NOT NULL)),
    CHECK ((attempt_count = 0) = (latest_attempt_id IS NULL))
);
CREATE INDEX actions_state ON actions (owner_id, state);

-- +goose StatementBegin
CREATE FUNCTION pa_actions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    m record;
    ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'actions are never deleted (ledger history)'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'proposed' OR NEW.revision <> 1 OR NEW.attempt_count <> 0 OR NEW.evidence_ref IS NOT NULL
           OR NEW.authorization_revision <> 1 THEN
            RAISE EXCEPTION 'actions start proposed at revision 1 with no attempt'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        SELECT * INTO m FROM capability_manifests c
            WHERE c.owner_id = NEW.owner_id AND c.id = NEW.capability_id AND c.version = NEW.tool_version;
        IF NOT FOUND OR NOT m.enabled OR m.operation <> NEW.operation OR m.side_effect <> NEW.side_effect
           OR m.approval_floor <> NEW.approval_floor OR m.retry_class <> NEW.retry_class
           OR m.account_id IS DISTINCT FROM NEW.account_id THEN
            RAISE EXCEPTION 'action does not match an enabled reviewed manifest'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: identity, canonical bytes and authorization are immutable.
    IF (to_jsonb(NEW) - ARRAY['state', 'revision', 'attempt_count', 'latest_attempt_id', 'evidence_ref',
                              'external_ref', 'reason_code', 'updated_at'])
       <> (to_jsonb(OLD) - ARRAY['state', 'revision', 'attempt_count', 'latest_attempt_id', 'evidence_ref',
                                 'external_ref', 'reason_code', 'updated_at']) THEN
        RAISE EXCEPTION 'canonical action is immutable (changed draft => new action)'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'action revision must advance by exactly 1'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IN ('confirmed', 'rejected', 'denied', 'expired', 'cancelled') THEN
        RAISE EXCEPTION 'action in final state % is immutable', OLD.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (OLD.evidence_ref IS NOT NULL AND NEW.evidence_ref IS DISTINCT FROM OLD.evidence_ref)
       OR (OLD.external_ref IS NOT NULL AND NEW.external_ref IS DISTINCT FROM OLD.external_ref)
       OR (OLD.latest_attempt_id IS NOT NULL AND NEW.latest_attempt_id IS DISTINCT FROM OLD.latest_attempt_id) THEN
        RAISE EXCEPTION 'action evidence and attempt pointers are set once'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state = OLD.state THEN
        IF NEW.attempt_count <> OLD.attempt_count THEN
            RAISE EXCEPTION 'attempt count changes only on claim'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    -- Allowed transitions (PA-06 state machine) and the role that may make them.
    ok := CASE
        WHEN OLD.state = 'proposed' AND NEW.state = 'awaiting_approval' THEN pa_acting_as('pa_broker')
        WHEN OLD.state = 'proposed' AND NEW.state = 'authorized' THEN
             pa_acting_as('pa_broker') AND OLD.approval_floor = 'none'
        WHEN OLD.state = 'proposed' AND NEW.state IN ('denied', 'expired', 'cancelled') THEN pa_acting_as('pa_broker')
        WHEN OLD.state = 'awaiting_approval' AND NEW.state IN ('authorized', 'denied') THEN pa_acting_as('pa_api')
        WHEN OLD.state = 'awaiting_approval' AND NEW.state IN ('expired', 'cancelled') THEN
             pa_acting_as('pa_api') OR pa_acting_as('pa_broker')
        WHEN OLD.state = 'authorized' AND NEW.state = 'dispatching' THEN
             pa_acting_as('pa_broker') AND NEW.attempt_count = OLD.attempt_count + 1
        WHEN OLD.state = 'authorized' AND NEW.state IN ('expired', 'cancelled') THEN
             pa_acting_as('pa_api') OR pa_acting_as('pa_broker')
        WHEN OLD.state = 'dispatching' AND NEW.state IN ('confirmed', 'rejected', 'unknown') THEN pa_acting_as('pa_broker')
        WHEN OLD.state = 'unknown' AND NEW.state IN ('confirmed', 'rejected', 'manual_review') THEN pa_acting_as('pa_broker')
        WHEN OLD.state = 'manual_review' AND NEW.state IN ('confirmed', 'rejected') THEN
             pa_acting_as('pa_broker') OR pa_acting_as('pa_api')
        ELSE false
    END;
    IF NOT ok THEN
        RAISE EXCEPTION 'action transition % -> % not allowed for this role', OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> 'dispatching' AND NEW.attempt_count <> OLD.attempt_count THEN
        RAISE EXCEPTION 'attempt count changes only on claim'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER actions_guard BEFORE INSERT OR UPDATE OR DELETE ON actions
    FOR EACH ROW EXECUTE FUNCTION pa_actions_guard();

-- capability_leases: opaque broker-issued grant bound to owner/run/action,
-- manifest revision, account, scope and fence. One lease per action.
CREATE TABLE capability_leases (
    id              pa_id         PRIMARY KEY,
    owner_id        pa_id         NOT NULL,
    run_id          pa_id         NOT NULL,
    action_id       pa_id         NULL,
    capability_id   pa_id         NOT NULL,
    version         pa_revision   NOT NULL,
    account_id      pa_id         NULL, -- TODO(M06, PA-10): composite FK -> accounts
    scope           jsonb         NOT NULL CHECK (jsonb_typeof(scope) = 'object'),
    restore_epoch   pa_generation NOT NULL,
    halt_generation pa_generation NOT NULL,
    issued_at       timestamptz   NOT NULL,
    expires_at      timestamptz   NOT NULL,
    revoked_at      timestamptz   NULL,
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (owner_id, action_id) REFERENCES actions (owner_id, id),
    FOREIGN KEY (owner_id, capability_id, version) REFERENCES capability_manifests (owner_id, id, version),
    CHECK (expires_at > issued_at),
    CHECK (expires_at <= issued_at + interval '15 minutes'),
    CHECK (revoked_at IS NULL OR revoked_at >= issued_at)
);
CREATE UNIQUE INDEX capability_leases_one_per_action ON capability_leases (action_id) WHERE action_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION pa_capability_leases_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'capability leases are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (to_jsonb(NEW) - 'revoked_at') <> (to_jsonb(OLD) - 'revoked_at')
       OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
        RAISE EXCEPTION 'capability lease is immutable; revoked_at is set once'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER capability_leases_guard BEFORE UPDATE OR DELETE ON capability_leases
    FOR EACH ROW EXECUTE FUNCTION pa_capability_leases_guard();

-- action_attempts: one row per authorized single attempt.
CREATE TABLE action_attempts (
    id                         pa_id         PRIMARY KEY,
    owner_id                   pa_id         NOT NULL,
    action_id                  pa_id         NOT NULL,
    attempt_no                 integer       NOT NULL CHECK (attempt_no >= 1),
    authorization_id           pa_id         NULL, -- FK -> approvals added in 00006
    authorization_revision     pa_revision   NULL,
    lease_id                   pa_id         NOT NULL,
    request_digest             pa_digest     NOT NULL,
    restore_epoch              pa_generation NOT NULL,
    halt_generation            pa_generation NOT NULL,
    state                      text          NOT NULL CHECK (state IN ('dispatching', 'confirmed', 'rejected', 'unknown')),
    started_at                 timestamptz   NOT NULL DEFAULT now(),
    external_request_started_at timestamptz  NULL,
    provider_key_expires_at    timestamptz   NULL,
    finished_at                timestamptz   NULL,
    external_ref               text          NULL CHECK (char_length(external_ref) BETWEEN 1 AND 200),
    error_class                pa_ident      NULL,
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, action_id, id),
    UNIQUE (action_id, attempt_no),
    -- An exact approval authorizes exactly one attempt.
    UNIQUE (authorization_id),
    FOREIGN KEY (owner_id, action_id) REFERENCES actions (owner_id, id),
    FOREIGN KEY (owner_id, lease_id) REFERENCES capability_leases (owner_id, id),
    CHECK ((authorization_id IS NULL) = (authorization_revision IS NULL)),
    CHECK ((state = 'dispatching') = (finished_at IS NULL)),
    CHECK (state <> 'unknown' OR error_class IS NOT NULL)
);
CREATE UNIQUE INDEX action_attempts_one_active ON action_attempts (action_id) WHERE state = 'dispatching';

-- +goose StatementBegin
CREATE FUNCTION pa_action_attempts_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    a record;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'action attempts are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT pa_acting_as('pa_broker') THEN
        RAISE EXCEPTION 'only the broker records attempts'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT * INTO a FROM actions x WHERE x.owner_id = NEW.owner_id AND x.id = NEW.action_id;
        IF NOT FOUND OR a.state <> 'authorized' OR NEW.state <> 'dispatching' OR NEW.finished_at IS NOT NULL
           OR NEW.attempt_no <> a.attempt_count + 1 OR NEW.request_digest <> a.digest
           OR NEW.restore_epoch <> a.restore_epoch OR NEW.halt_generation <> a.halt_generation
           OR NEW.external_request_started_at IS NOT NULL
           OR (NEW.authorization_id IS NULL AND a.approval_floor <> 'none')
           OR (NEW.authorization_id IS NOT NULL AND NEW.authorization_revision <> a.authorization_revision) THEN
            RAISE EXCEPTION 'attempt does not match the authorized action'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (to_jsonb(NEW) - ARRAY['state', 'external_request_started_at', 'provider_key_expires_at', 'finished_at',
                              'external_ref', 'error_class'])
       <> (to_jsonb(OLD) - ARRAY['state', 'external_request_started_at', 'provider_key_expires_at', 'finished_at',
                                 'external_ref', 'error_class'])
       OR (OLD.external_request_started_at IS NOT NULL AND NEW.external_request_started_at IS DISTINCT FROM OLD.external_request_started_at)
       OR (OLD.provider_key_expires_at IS NOT NULL AND NEW.provider_key_expires_at IS DISTINCT FROM OLD.provider_key_expires_at)
       OR (OLD.finished_at IS NOT NULL AND NEW.finished_at IS DISTINCT FROM OLD.finished_at)
       OR (OLD.external_ref IS NOT NULL AND NEW.external_ref IS DISTINCT FROM OLD.external_ref) THEN
        RAISE EXCEPTION 'attempt identity and recorded evidence are immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT ((OLD.state = NEW.state AND OLD.state = 'dispatching')
            OR (OLD.state = 'dispatching' AND NEW.state IN ('confirmed', 'rejected', 'unknown'))
            OR (OLD.state = 'unknown' AND NEW.state IN ('confirmed', 'rejected'))) THEN
        RAISE EXCEPTION 'attempt transition % -> % not allowed', OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER action_attempts_guard BEFORE INSERT OR UPDATE OR DELETE ON action_attempts
    FOR EACH ROW EXECUTE FUNCTION pa_action_attempts_guard();

-- reconciliation_observations: immutable read-only observations. Owner
-- manual observations carry the actor.
CREATE TABLE reconciliation_observations (
    id              pa_id       PRIMARY KEY,
    owner_id        pa_id       NOT NULL,
    action_id       pa_id       NOT NULL,
    attempt_id      pa_id       NOT NULL,
    observation     text        NOT NULL CHECK (observation IN ('effect', 'no_effect', 'inconclusive')),
    evidence        jsonb       NOT NULL CHECK (jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 4096),
    evidence_digest pa_digest   NOT NULL,
    source          text        NOT NULL CHECK (source IN ('provider_response', 'provider_query', 'owner_manual')),
    adapter_version text        NOT NULL CHECK (adapter_version ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    observed_at     timestamptz NOT NULL DEFAULT now(),
    actor_id        pa_id       NULL,
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, action_id, id),
    FOREIGN KEY (owner_id, action_id, attempt_id) REFERENCES action_attempts (owner_id, action_id, id),
    FOREIGN KEY (owner_id, actor_id) REFERENCES users (owner_id, id),
    CHECK ((source = 'owner_manual') = (actor_id IS NOT NULL))
);
CREATE TRIGGER reconciliation_observations_append_only BEFORE UPDATE OR DELETE ON reconciliation_observations
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- Circular FKs within the stage, added after both sides exist.
ALTER TABLE actions ADD CONSTRAINT actions_latest_attempt_fkey
    FOREIGN KEY (owner_id, id, latest_attempt_id) REFERENCES action_attempts (owner_id, action_id, id) NOT VALID;
ALTER TABLE actions VALIDATE CONSTRAINT actions_latest_attempt_fkey;
ALTER TABLE actions ADD CONSTRAINT actions_evidence_fkey
    FOREIGN KEY (owner_id, id, evidence_ref) REFERENCES reconciliation_observations (owner_id, action_id, id) NOT VALID;
ALTER TABLE actions VALIDATE CONSTRAINT actions_evidence_fkey;

-- Deferred FKs from earlier stages.
ALTER TABLE policy_decisions ADD COLUMN capability_version pa_revision NULL;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_capability_pair
    CHECK ((capability_id IS NULL) = (capability_version IS NULL)) NOT VALID;
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_capability_pair;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_capability_fkey
    FOREIGN KEY (owner_id, capability_id, capability_version) REFERENCES capability_manifests (owner_id, id, version) NOT VALID;
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_capability_fkey;
ALTER TABLE release_grants ADD CONSTRAINT release_grants_authorization_action_fkey
    FOREIGN KEY (owner_id, authorization_action_id) REFERENCES actions (owner_id, id) NOT VALID;
ALTER TABLE release_grants VALIDATE CONSTRAINT release_grants_authorization_action_fkey;
ALTER TABLE bot_revisions ADD CONSTRAINT bot_revisions_approval_action_fkey
    FOREIGN KEY (owner_id, approval_action_id) REFERENCES actions (owner_id, id) NOT VALID;
ALTER TABLE bot_revisions VALIDATE CONSTRAINT bot_revisions_approval_action_fkey;

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md). The worker has no privilege on
-- any M04 table: proposals, claims and dispatch go through the broker.
------------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION pa_fence_share() TO pa_api, pa_broker;

GRANT SELECT, INSERT ON capability_manifests TO pa_api;
GRANT UPDATE (enabled) ON capability_manifests TO pa_api;
GRANT SELECT ON capability_manifests TO pa_broker;
GRANT SELECT, INSERT ON manifest_reviews TO pa_api;
GRANT SELECT ON manifest_reviews TO pa_broker;
GRANT SELECT, INSERT ON bot_capabilities TO pa_api;
GRANT UPDATE (version, scope, revision, updated_at) ON bot_capabilities TO pa_api;
GRANT SELECT ON bot_capabilities TO pa_broker;

GRANT SELECT, INSERT ON capability_leases TO pa_broker;
GRANT UPDATE (revoked_at) ON capability_leases TO pa_broker;

GRANT SELECT, INSERT ON actions TO pa_broker;
GRANT UPDATE (state, revision, attempt_count, latest_attempt_id, evidence_ref, external_ref, reason_code, updated_at)
    ON actions TO pa_broker;
GRANT SELECT ON actions TO pa_api;
-- API: owner decisions (awaiting_approval -> authorized/denied, cancel) and
-- owner manual resolution of manual_review with an owner_manual observation.
GRANT UPDATE (state, revision, reason_code, evidence_ref, external_ref, updated_at) ON actions TO pa_api;

GRANT SELECT, INSERT ON action_attempts TO pa_broker;
GRANT UPDATE (state, external_request_started_at, provider_key_expires_at, finished_at, external_ref, error_class)
    ON action_attempts TO pa_broker;
GRANT SELECT ON action_attempts TO pa_api;

GRANT SELECT, INSERT ON reconciliation_observations TO pa_broker, pa_api;

-- Broker verifies that a proposal's response is the step's committed response.
GRANT SELECT ON run_steps TO pa_broker;

GRANT SELECT ON capability_manifests, manifest_reviews, bot_capabilities, capability_leases, actions,
    action_attempts, reconciliation_observations TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when M04 ledger tables hold data.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM capability_manifests) OR EXISTS (SELECT 1 FROM actions)
       OR EXISTS (SELECT 1 FROM capability_leases) THEN
        RAISE EXCEPTION 'refusing M04 (00005) down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

REVOKE SELECT ON run_steps FROM pa_broker;
ALTER TABLE bot_revisions DROP CONSTRAINT bot_revisions_approval_action_fkey;
ALTER TABLE release_grants DROP CONSTRAINT release_grants_authorization_action_fkey;
ALTER TABLE policy_decisions DROP CONSTRAINT policy_decisions_capability_fkey;
ALTER TABLE policy_decisions DROP CONSTRAINT policy_decisions_capability_pair;
ALTER TABLE policy_decisions DROP COLUMN capability_version;
ALTER TABLE actions DROP CONSTRAINT actions_evidence_fkey;
ALTER TABLE actions DROP CONSTRAINT actions_latest_attempt_fkey;
DROP TABLE reconciliation_observations;
DROP TABLE action_attempts;
DROP FUNCTION pa_action_attempts_guard();
DROP TABLE capability_leases;
DROP FUNCTION pa_capability_leases_guard();
DROP TABLE actions;
DROP FUNCTION pa_actions_guard();
DROP TABLE bot_capabilities;
DROP TABLE manifest_reviews;
DROP FUNCTION pa_manifest_reviews_insert_guard();
DROP TABLE capability_manifests;
DROP FUNCTION pa_capability_manifests_guard();
DROP FUNCTION pa_target_shape_valid(jsonb);
DROP FUNCTION pa_acting_as(text);
DROP FUNCTION pa_fence_share();
