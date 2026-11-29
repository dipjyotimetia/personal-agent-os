-- M04 (W0-03b/c) — exact approvals, WebAuthn challenges, rules and drafts.
--
-- Owners (docs/architecture/migrations.md stage M04):
--   PA-07: approvals, webauthn_challenges, rules, drafts, draft_revisions
-- Prerequisite: 00005 (actions, action_attempts). PA-16 owns passkeys and
-- auth_sessions (00001); challenges reference them.
--
-- Circular FK of the stage, added now that both tables exist (NOT VALID,
-- then VALIDATE):
--   action_attempts(owner_id, action_id, authorization_id, authorization_revision)
--        -> approvals(owner_id, action_id, id, authorization_revision)
--
-- Safer restrictions relative to the PA-07 schema text (recorded in
-- docs/architecture/migration-inventory.md):
--   * approvals bind the exact action digest by composite FK to
--     actions(owner_id, id, digest); at most one pending/allowed approval per
--     action; an allow records decision_method 'webauthn_uv', the session
--     and an assertion metadata digest (never the assertion itself).
--   * approvals.challenge_id is added to link the consumed challenge.
--   * standing allow rules cannot be enabled in this stage (rules_no_standing_allow);
--     no wildcard target matcher.
--   * transitions and the role that may make them are enforced by trigger:
--     only pa_broker inserts/consumes approvals, only pa_api records
--     allow/deny decisions, nobody re-opens a final approval.

-- +goose Up

CREATE TABLE approvals (
    id                     pa_id         PRIMARY KEY,
    owner_id               pa_id         NOT NULL,
    action_id              pa_id         NOT NULL,
    authorization_revision pa_revision   NOT NULL,
    authorized_attempt_no  integer       NOT NULL CHECK (authorized_attempt_no >= 1),
    action_digest          pa_digest     NOT NULL,
    policy_revision        pa_revision   NOT NULL,
    restore_epoch          pa_generation NOT NULL,
    halt_generation        pa_generation NOT NULL,
    session_id             pa_id         NULL,
    purpose                pa_ident      NOT NULL,
    severity               text          NOT NULL CHECK (severity IN ('standard', 'high_risk')),
    state                  text          NOT NULL CHECK (state IN ('pending', 'allowed', 'denied', 'expired', 'consumed', 'revoked')),
    expires_at             timestamptz   NOT NULL,
    decided_at             timestamptz   NULL,
    decided_by             pa_id         NULL,
    decision_method        text          NULL CHECK (decision_method IN ('webauthn_uv', 'owner_session_deny')),
    assertion_digest       pa_digest     NULL,
    challenge_id           pa_id         NULL,
    reason_code            pa_ident      NULL,
    revision               pa_revision   NOT NULL,
    consumed_at            timestamptz   NULL,
    created_at             timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (action_id, authorization_revision),
    UNIQUE (owner_id, id, authorization_revision),
    UNIQUE (owner_id, action_id, id, authorization_revision),
    FOREIGN KEY (owner_id, action_id, action_digest) REFERENCES actions (owner_id, id, digest),
    FOREIGN KEY (owner_id, session_id) REFERENCES auth_sessions (owner_id, id),
    FOREIGN KEY (owner_id, decided_by) REFERENCES users (owner_id, id),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    CHECK (expires_at > created_at),
    CHECK (expires_at <= created_at + interval '24 hours'),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK ((decided_at IS NULL) = (decided_by IS NULL) AND (decided_at IS NULL) = (decision_method IS NULL)),
    CHECK (state NOT IN ('allowed', 'consumed', 'denied') OR decided_at IS NOT NULL),
    CHECK (state NOT IN ('allowed', 'consumed')
           OR (decision_method = 'webauthn_uv' AND assertion_digest IS NOT NULL AND session_id IS NOT NULL
               AND challenge_id IS NOT NULL)),
    CHECK (state <> 'denied' OR decision_method IS NOT NULL),
    CHECK (state NOT IN ('expired', 'revoked') OR reason_code IS NOT NULL)
);
-- At most one live approval per action (pending or allowed).
CREATE UNIQUE INDEX approvals_one_live ON approvals (action_id) WHERE state IN ('pending', 'allowed');
CREATE INDEX approvals_due ON approvals (expires_at) WHERE state IN ('pending', 'allowed');

-- +goose StatementBegin
CREATE FUNCTION pa_approvals_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    a record;
    ok boolean;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'approvals are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NOT pa_acting_as('pa_broker') THEN
            RAISE EXCEPTION 'only the broker requests approvals'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        SELECT * INTO a FROM actions x WHERE x.owner_id = NEW.owner_id AND x.id = NEW.action_id;
        IF NOT FOUND OR a.state NOT IN ('proposed', 'awaiting_approval') OR NEW.state <> 'pending' OR NEW.revision <> 1
           OR NEW.authorization_revision <> a.authorization_revision OR NEW.authorized_attempt_no <> a.attempt_count + 1
           OR NEW.policy_revision <> a.policy_revision OR NEW.restore_epoch <> a.restore_epoch
           OR NEW.halt_generation <> a.halt_generation OR NEW.expires_at > a.expires_at
           OR NEW.decided_at IS NOT NULL OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'approval request does not match the action'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (to_jsonb(NEW) - ARRAY['state', 'revision', 'decided_at', 'decided_by', 'decision_method', 'session_id',
                              'assertion_digest', 'challenge_id', 'reason_code', 'consumed_at'])
       <> (to_jsonb(OLD) - ARRAY['state', 'revision', 'decided_at', 'decided_by', 'decision_method', 'session_id',
                                 'assertion_digest', 'challenge_id', 'reason_code', 'consumed_at'])
       OR NEW.revision <> OLD.revision + 1
       OR (OLD.decided_at IS NOT NULL AND (NEW.decided_at IS DISTINCT FROM OLD.decided_at
           OR NEW.decided_by IS DISTINCT FROM OLD.decided_by OR NEW.decision_method IS DISTINCT FROM OLD.decision_method
           OR NEW.session_id IS DISTINCT FROM OLD.session_id OR NEW.assertion_digest IS DISTINCT FROM OLD.assertion_digest
           OR NEW.challenge_id IS DISTINCT FROM OLD.challenge_id)) THEN
        RAISE EXCEPTION 'approval body and recorded decision are immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    ok := CASE
        WHEN OLD.state = 'pending' AND NEW.state IN ('allowed', 'denied') THEN pa_acting_as('pa_api')
        WHEN OLD.state = 'pending' AND NEW.state IN ('expired', 'revoked') THEN pa_acting_as('pa_api') OR pa_acting_as('pa_broker')
        WHEN OLD.state = 'allowed' AND NEW.state = 'consumed' THEN pa_acting_as('pa_broker')
        WHEN OLD.state = 'allowed' AND NEW.state IN ('expired', 'revoked') THEN pa_acting_as('pa_api') OR pa_acting_as('pa_broker')
        ELSE false
    END;
    IF NOT ok THEN
        RAISE EXCEPTION 'approval transition % -> % not allowed for this role', OLD.state, NEW.state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER approvals_guard BEFORE INSERT OR UPDATE OR DELETE ON approvals
    FOR EACH ROW EXECUTE FUNCTION pa_approvals_guard();

-- webauthn_challenges: random 32-byte challenges, only the SHA-256 hash is
-- stored. Purpose-bound; login/enroll/resume challenges cannot carry an
-- approval binding. 5 minute maximum lifetime; used_at set once.
CREATE TABLE webauthn_challenges (
    id                     pa_id       PRIMARY KEY,
    owner_id               pa_id       NOT NULL,
    challenge_hash         pa_digest   NOT NULL UNIQUE,
    approval_id            pa_id       NULL,
    authorization_revision pa_revision NULL,
    action_digest          pa_digest   NULL,
    session_id             pa_id       NOT NULL,
    principal_id           pa_id       NOT NULL,
    rp_id                  text        NOT NULL CHECK (rp_id ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$'
                                           AND char_length(rp_id) <= 253),
    origin                 text        NOT NULL CHECK (origin ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$'),
    purpose                text        NOT NULL CHECK (purpose IN ('login', 'enroll', 'approve', 'resume')),
    expires_at             timestamptz NOT NULL,
    used_at                timestamptz NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, session_id) REFERENCES auth_sessions (owner_id, id),
    FOREIGN KEY (owner_id, principal_id) REFERENCES users (owner_id, id),
    FOREIGN KEY (owner_id, approval_id, authorization_revision) REFERENCES approvals (owner_id, id, authorization_revision),
    CHECK ((purpose = 'approve') = (approval_id IS NOT NULL)),
    CHECK ((approval_id IS NULL) = (authorization_revision IS NULL) AND (approval_id IS NULL) = (action_digest IS NULL)),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes'),
    CHECK (used_at IS NULL OR used_at <= expires_at)
);

-- +goose StatementBegin
CREATE FUNCTION pa_webauthn_challenges_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'challenges are never deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.used_at IS NOT NULL OR (NEW.approval_id IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM approvals p WHERE p.owner_id = NEW.owner_id AND p.id = NEW.approval_id
                 AND p.action_digest = NEW.action_digest AND p.state = 'pending' AND NEW.expires_at <= p.expires_at)) THEN
            RAISE EXCEPTION 'challenge binding does not match a pending approval'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (to_jsonb(NEW) - 'used_at') <> (to_jsonb(OLD) - 'used_at') OR OLD.used_at IS NOT NULL OR NEW.used_at IS NULL THEN
        RAISE EXCEPTION 'challenge is single use and immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER webauthn_challenges_guard BEFORE INSERT OR UPDATE OR DELETE ON webauthn_challenges
    FOR EACH ROW EXECUTE FUNCTION pa_webauthn_challenges_guard();

ALTER TABLE approvals ADD CONSTRAINT approvals_challenge_fkey
    FOREIGN KEY (owner_id, challenge_id) REFERENCES webauthn_challenges (owner_id, id) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_challenge_fkey;

-- rules: optional standing rules (PA-07). Exact target matcher only; no
-- wildcard; standing allow cannot be enabled in this stage.
CREATE TABLE rules (
    id              pa_id          PRIMARY KEY,
    owner_id        pa_id          NOT NULL,
    capability_id   pa_id          NOT NULL,
    version         pa_revision    NOT NULL,
    account_id      pa_id          NULL, -- TODO(M06, PA-10): composite FK -> accounts
    target_matcher  jsonb          NOT NULL CHECK (pa_target_shape_valid(target_matcher)),
    arg_constraints jsonb          NOT NULL CHECK (jsonb_typeof(arg_constraints) = 'object'),
    effect          pa_enum_effect NOT NULL,
    expiry          timestamptz    NOT NULL,
    approved_by     pa_id          NOT NULL,
    policy_revision pa_revision    NOT NULL,
    enabled         boolean        NOT NULL DEFAULT false,
    created_at      timestamptz    NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, capability_id, version) REFERENCES capability_manifests (owner_id, id, version),
    FOREIGN KEY (owner_id, approved_by) REFERENCES users (owner_id, id),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    CHECK (expiry > created_at),
    CONSTRAINT rules_no_standing_allow CHECK (NOT (enabled AND effect = 'allow'))
);

-- +goose StatementBegin
CREATE FUNCTION pa_rules_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rules are never deleted (disable instead)'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (to_jsonb(NEW) - 'enabled') <> (to_jsonb(OLD) - 'enabled') THEN
        RAISE EXCEPTION 'rule body is immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER rules_guard BEFORE UPDATE OR DELETE ON rules
    FOR EACH ROW EXECUTE FUNCTION pa_rules_guard();

-- drafts / draft_revisions: immutable revisions; an edit is a new revision
-- and a new action (outstanding approvals of the old action are revoked by
-- the approvals service).
CREATE TABLE drafts (
    id              pa_id       PRIMARY KEY,
    owner_id        pa_id       NOT NULL REFERENCES users (id),
    action_id       pa_id       NULL,
    latest_revision pa_revision NOT NULL,
    state           text        NOT NULL CHECK (state IN ('open', 'submitted', 'superseded', 'discarded')),
    revision        pa_revision NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, action_id) REFERENCES actions (owner_id, id)
);

CREATE TABLE draft_revisions (
    owner_id        pa_id       NOT NULL,
    draft_id        pa_id       NOT NULL,
    revision        pa_revision NOT NULL,
    body_ref        pa_id       NOT NULL,
    recipients      jsonb       NOT NULL CHECK (jsonb_typeof(recipients) = 'array'),
    attachment_refs jsonb       NOT NULL CHECK (jsonb_typeof(attachment_refs) = 'array'),
    digest          pa_digest   NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (draft_id, revision),
    FOREIGN KEY (owner_id, draft_id) REFERENCES drafts (owner_id, id),
    FOREIGN KEY (owner_id, body_ref) REFERENCES artifacts (owner_id, id)
);
CREATE TRIGGER draft_revisions_append_only BEFORE UPDATE OR DELETE ON draft_revisions
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- Circular action-attempt/approval FK: an attempt names the exact approval
-- (and authorization revision) of its own action.
ALTER TABLE action_attempts ADD CONSTRAINT action_attempts_authorization_fkey
    FOREIGN KEY (owner_id, action_id, authorization_id, authorization_revision)
    REFERENCES approvals (owner_id, action_id, id, authorization_revision) NOT VALID;
ALTER TABLE action_attempts VALIDATE CONSTRAINT action_attempts_authorization_fkey;

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md). Broker requests, consumes,
-- expires and revokes; the API records owner decisions and challenges; the
-- worker has no privilege on approvals at all.
------------------------------------------------------------------------------
GRANT SELECT, INSERT ON approvals TO pa_broker;
GRANT UPDATE (state, revision, consumed_at, reason_code) ON approvals TO pa_broker;
GRANT SELECT ON approvals TO pa_api;
GRANT UPDATE (state, revision, decided_at, decided_by, decision_method, session_id, assertion_digest, challenge_id,
    reason_code) ON approvals TO pa_api;

GRANT SELECT, INSERT ON webauthn_challenges TO pa_api;
GRANT UPDATE (used_at) ON webauthn_challenges TO pa_api;

GRANT SELECT, INSERT ON rules TO pa_api;
GRANT UPDATE (enabled) ON rules TO pa_api;
GRANT SELECT ON rules TO pa_broker;

GRANT SELECT, INSERT ON drafts TO pa_api;
GRANT UPDATE (action_id, latest_revision, state, revision, updated_at) ON drafts TO pa_api;
GRANT SELECT, INSERT ON draft_revisions TO pa_api;
GRANT SELECT ON drafts, draft_revisions TO pa_broker;

GRANT SELECT ON approvals, webauthn_challenges, rules, drafts, draft_revisions TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when approval tables hold data.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM approvals) OR EXISTS (SELECT 1 FROM webauthn_challenges)
       OR EXISTS (SELECT 1 FROM rules) OR EXISTS (SELECT 1 FROM drafts) THEN
        RAISE EXCEPTION 'refusing M04 (00006) down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

ALTER TABLE action_attempts DROP CONSTRAINT action_attempts_authorization_fkey;
DROP TABLE draft_revisions;
DROP TABLE drafts;
DROP TABLE rules;
DROP FUNCTION pa_rules_guard();
ALTER TABLE approvals DROP CONSTRAINT approvals_challenge_fkey;
DROP TABLE webauthn_challenges;
DROP FUNCTION pa_webauthn_challenges_guard();
DROP TABLE approvals;
DROP FUNCTION pa_approvals_guard();
