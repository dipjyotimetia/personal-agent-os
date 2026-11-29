-- M03 (W0-01c) — runs/steps, root outbox/inbox and information-flow lineage.
--
-- Owners (docs/architecture/migrations.md stage M03):
--   PA-02: runs, run_steps, outbox, inbox
--   PA-04: context_items, provenance_edges, context_snapshots, sink_policies,
--          release_grants
-- Deferred FKs now possible and added here:
--   artifacts(owner_id, run_id)        -> runs(owner_id, id)  (PA-17 x PA-02)
--   policy_decisions(owner_id, run_id) -> runs(owner_id, id)  (PA-01 x PA-02)
-- Still deferred (nullable columns, no FK yet):
--   context_snapshots.model_policy_revision -> PA-03 model policy (M05)
--   release_grants.authorization_action_id  -> PA-06/PA-07 actions (M04); NOT NULL before gate
--   release_grants.account_id, sink_policies.target_id -> PA-10 accounts/targets (M06)
--
-- Lineage acyclicity: the DB rejects self-loops (CHECK parent_id <> child_id)
-- and edges are append-only. Longer cycles, including concurrently inserted
-- ones, are prevented by the PA-04 application insert protocol (owner graph
-- lock + reachability check in the same transaction; AUD-04-T1), not by this
-- schema.

-- +goose Up

------------------------------------------------------------------------------
-- PA-02 runs and steps
------------------------------------------------------------------------------

CREATE TABLE runs (
    id                   pa_id         PRIMARY KEY,
    owner_id             pa_id         NOT NULL REFERENCES users (id),
    session_id           pa_id         NOT NULL,
    bot_id               pa_id         NOT NULL,
    parent_run_id        pa_id         NULL,
    root_run_id          pa_id         NOT NULL,
    mode                 text          NOT NULL CHECK (mode IN ('direct', 'workflow', 'autonomous')),
    start_mode           text          NOT NULL CHECK (start_mode IN ('root', 'child', 'direct')),
    workflow_type        pa_ident      NULL,
    origin               pa_ident      NOT NULL,
    temporal_workflow_id text          NULL UNIQUE CHECK (char_length(temporal_workflow_id) BETWEEN 1 AND 255),
    status               text          NOT NULL CHECK (status IN (
                             'queued', 'running', 'paused', 'waiting_approval', 'waiting_child',
                             'waiting_reconciliation', 'cancelling', 'succeeded', 'failed', 'cancelled')),
    revision             pa_revision   NOT NULL,
    labels               jsonb         NOT NULL CHECK (pa_labels_valid(labels)),
    deadline             timestamptz   NOT NULL,
    max_steps            integer       NOT NULL CHECK (max_steps > 0),
    policy_revision      pa_revision   NOT NULL,
    fence_epoch          pa_generation NOT NULL,
    halt_generation      pa_generation NOT NULL,
    cancel_requested_at  timestamptz   NULL,
    terminal_reason      pa_ident      NULL,
    outcome_ref          pa_id         NULL,
    created_at           timestamptz   NOT NULL DEFAULT now(),
    updated_at           timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, session_id) REFERENCES sessions (owner_id, id),
    FOREIGN KEY (owner_id, bot_id) REFERENCES bots (owner_id, id),
    FOREIGN KEY (owner_id, parent_run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (owner_id, root_run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    FOREIGN KEY (owner_id, outcome_ref) REFERENCES artifacts (owner_id, id),
    -- Root/direct runs are their own root; children have a distinct parent and root.
    CHECK ((start_mode = 'child') = (parent_run_id IS NOT NULL)),
    CHECK ((start_mode = 'child') = (root_run_id <> id)),
    CHECK (parent_run_id IS NULL OR parent_run_id <> id),
    -- Direct runs have no Temporal workflow; root/child runs always do.
    CHECK ((start_mode = 'direct') = (temporal_workflow_id IS NULL)),
    CHECK (start_mode <> 'direct' OR mode = 'direct'),
    CHECK ((status IN ('succeeded', 'failed', 'cancelled')) = (terminal_reason IS NOT NULL))
);

-- run_steps: step_no is 1-based (contracts.StepKey: StepNo >= 1). PA-02 text
-- says CHECK >= 0; the stricter rule is used so step 0 can never alias an
-- unset StepNo (safer restriction, recorded in role-grants.md decisions).
CREATE TABLE run_steps (
    id                 pa_id       PRIMARY KEY,
    owner_id           pa_id       NOT NULL,
    run_id             pa_id       NOT NULL,
    step_no            integer     NOT NULL CHECK (step_no >= 1),
    status             text        NOT NULL CHECK (status IN ('pending', 'running', 'committed', 'failed', 'cancelled')),
    checkpoint_ref     pa_id       NULL,
    response_ref       pa_id       NULL,
    attempt_generation pa_revision NOT NULL,
    committed_at       timestamptz NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (run_id, step_no),
    UNIQUE (owner_id, run_id, step_no),
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (owner_id, checkpoint_ref) REFERENCES artifacts (owner_id, id),
    FOREIGN KEY (owner_id, response_ref) REFERENCES artifacts (owner_id, id),
    CHECK ((status = 'committed') = (committed_at IS NOT NULL)),
    CHECK (status <> 'committed' OR response_ref IS NOT NULL)
);

-- Deferred FKs from M01/M02 now that runs exist.
ALTER TABLE artifacts ADD CONSTRAINT artifacts_run_fkey
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id) NOT VALID;
ALTER TABLE artifacts VALIDATE CONSTRAINT artifacts_run_fkey;
ALTER TABLE policy_decisions ADD CONSTRAINT policy_decisions_run_fkey
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id) NOT VALID;
ALTER TABLE policy_decisions VALIDATE CONSTRAINT policy_decisions_run_fkey;

------------------------------------------------------------------------------
-- PA-02 root outbox / inbox
------------------------------------------------------------------------------

-- outbox: written atomically with the root business change. Relays claim
-- with FOR UPDATE SKIP LOCKED and a bounded lease; I/O happens outside the
-- transaction. restore_epoch/halt_generation capture the fence so PA-20 can
-- quarantine stale external-mutating events after restore.
CREATE TABLE outbox (
    id              pa_id         PRIMARY KEY,
    owner_id        pa_id         NOT NULL REFERENCES users (id),
    event_id        pa_id         NOT NULL UNIQUE,
    event_type      pa_ident      NOT NULL,
    schema_version  integer       NOT NULL CHECK (schema_version >= 1),
    aggregate_id    pa_id         NOT NULL,
    revision        pa_revision   NOT NULL,
    correlation_id  pa_id         NOT NULL,
    envelope        jsonb         NOT NULL CHECK (jsonb_typeof(envelope) = 'object'),
    restore_epoch   pa_generation NOT NULL,
    halt_generation pa_generation NOT NULL,
    available_at    timestamptz   NOT NULL DEFAULT now(),
    attempts        integer       NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_until     timestamptz   NULL,
    lease_owner     text          NULL CHECK (char_length(lease_owner) BETWEEN 1 AND 200),
    delivered_at    timestamptz   NULL,
    quarantined_at  timestamptz   NULL,
    created_at      timestamptz   NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    CHECK ((lease_until IS NULL) = (lease_owner IS NULL)),
    CHECK (delivered_at IS NULL OR quarantined_at IS NULL)
);
CREATE INDEX outbox_pending ON outbox (available_at)
    WHERE delivered_at IS NULL AND quarantined_at IS NULL;

-- inbox: GLOBAL infrastructure dedupe metadata (exempt from owner scope):
-- one row per (consumer, event_id), append-only. Owner authority is carried
-- by the referenced event/aggregate, not by this row.
CREATE TABLE inbox (
    consumer    pa_ident    NOT NULL,
    event_id    pa_id       NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, event_id)
);
CREATE TRIGGER inbox_append_only BEFORE UPDATE OR DELETE ON inbox
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

------------------------------------------------------------------------------
-- PA-04 lineage and information flow
------------------------------------------------------------------------------

-- context_items: label columns are the contracts enums. The composite FK
-- (owner_id, artifact_id, digest) pins the exact artifact content digest.
-- Instruction authority requires trusted, untainted integrity.
CREATE TABLE context_items (
    id              pa_id                   PRIMARY KEY,
    owner_id        pa_id                   NOT NULL REFERENCES users (id),
    run_id          pa_id                   NULL,
    kind            pa_ident                NOT NULL,
    artifact_id     pa_id                   NOT NULL,
    digest          pa_digest               NOT NULL,
    integrity       pa_enum_integrity       NOT NULL,
    confidentiality pa_enum_confidentiality NOT NULL,
    residency       pa_enum_residency       NOT NULL,
    tainted         boolean                 NOT NULL,
    authority       pa_enum_authority       NOT NULL,
    source_revision pa_revision             NOT NULL,
    label_version   integer                 NOT NULL CHECK (label_version >= 1),
    created_at      timestamptz             NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, run_id) REFERENCES runs (owner_id, id),
    FOREIGN KEY (owner_id, artifact_id, digest) REFERENCES artifacts (owner_id, id, blob_digest),
    CHECK (integrity <> 'untrusted' OR tainted),
    CHECK (authority = 'data' OR (NOT tainted AND integrity IN ('system_controlled', 'owner_confirmed')))
);
-- Context items are immutable records; reclassification creates a new
-- reviewed record (PA-04).
CREATE TRIGGER context_items_append_only BEFORE UPDATE OR DELETE ON context_items
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

CREATE TABLE provenance_edges (
    owner_id   pa_id       NOT NULL,
    parent_id  pa_id       NOT NULL,
    child_id   pa_id       NOT NULL,
    transform  pa_ident    NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, parent_id, child_id),
    FOREIGN KEY (owner_id, parent_id) REFERENCES context_items (owner_id, id),
    FOREIGN KEY (owner_id, child_id) REFERENCES context_items (owner_id, id),
    CHECK (parent_id <> child_id)
);
CREATE INDEX provenance_edges_child ON provenance_edges (owner_id, child_id);
CREATE TRIGGER provenance_edges_append_only BEFORE UPDATE OR DELETE ON provenance_edges
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- context_snapshots: frozen per step attempt; only invalidated_at may be set.
CREATE TABLE context_snapshots (
    id                    pa_id       PRIMARY KEY,
    owner_id              pa_id       NOT NULL,
    run_id                pa_id       NOT NULL,
    step_no               integer     NOT NULL CHECK (step_no >= 1),
    attempt_generation    pa_revision NOT NULL,
    model_policy_revision pa_revision NULL, -- TODO(M05, PA-03): FK -> model policy revisions
    item_refs             jsonb       NOT NULL CHECK (jsonb_typeof(item_refs) = 'array'),
    labels                jsonb       NOT NULL CHECK (pa_labels_valid(labels)),
    token_estimate        integer     NOT NULL CHECK (token_estimate >= 0),
    digest                pa_digest   NOT NULL,
    invalidated_at        timestamptz NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (run_id, step_no, attempt_generation),
    FOREIGN KEY (owner_id, run_id, step_no) REFERENCES run_steps (owner_id, run_id, step_no)
);

-- +goose StatementBegin
CREATE FUNCTION pa_context_snapshots_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'invalidated_at') <> (to_jsonb(OLD) - 'invalidated_at')
       OR (OLD.invalidated_at IS NOT NULL AND NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at) THEN
        RAISE EXCEPTION 'context snapshot is frozen'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER context_snapshots_guard BEFORE UPDATE ON context_snapshots
    FOR EACH ROW EXECUTE FUNCTION pa_context_snapshots_guard();

-- sink_policies: explicit recipients only (target_id NOT NULL, no wildcard);
-- disabled by default. New revision = new row.
CREATE TABLE sink_policies (
    id                   pa_id                   PRIMARY KEY,
    owner_id             pa_id                   NOT NULL REFERENCES users (id),
    sink_kind            pa_ident                NOT NULL,
    target_id            pa_id                   NOT NULL, -- TODO(M06, PA-10): FK -> registered targets/accounts
    purpose              pa_ident                NOT NULL,
    max_confidentiality  pa_enum_confidentiality NOT NULL,
    residency_constraint pa_enum_residency       NOT NULL,
    enabled              boolean                 NOT NULL DEFAULT false,
    revision             pa_revision             NOT NULL,
    created_at           timestamptz             NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, sink_kind, target_id, purpose, revision)
);

-- release_grants: exact single-use owner-authorized release of one input
-- (pinned digest) to one sink. consumed_at is set once.
CREATE TABLE release_grants (
    id                      pa_id                   PRIMARY KEY,
    owner_id                pa_id                   NOT NULL REFERENCES users (id),
    input_ref               pa_id                   NOT NULL,
    digest                  pa_digest               NOT NULL,
    sink_kind               pa_ident                NOT NULL,
    target_id               pa_id                   NOT NULL, -- TODO(M06, PA-10): FK -> registered targets
    account_id              pa_id                   NULL,     -- TODO(M06, PA-10): composite FK -> accounts
    purpose                 pa_ident                NOT NULL,
    max_label               pa_enum_confidentiality NOT NULL,
    authorization_action_id pa_id                   NULL,     -- TODO(M04, PA-06/07): composite FK -> actions; NOT NULL before gate
    policy_revision         pa_revision             NOT NULL,
    expires_at              timestamptz             NOT NULL,
    consumed_at             timestamptz             NULL,
    revision                pa_revision             NOT NULL,
    created_at              timestamptz             NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    FOREIGN KEY (owner_id, input_ref, digest) REFERENCES artifacts (owner_id, id, blob_digest),
    FOREIGN KEY (owner_id, policy_revision) REFERENCES policy_revisions (owner_id, version),
    CHECK (expires_at > created_at),
    -- Restricted data is never releasable by grant (no override of restricted credentials).
    CHECK (max_label <> 'restricted')
);

-- +goose StatementBegin
CREATE FUNCTION pa_release_grants_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['consumed_at', 'revision']) <> (to_jsonb(OLD) - ARRAY['consumed_at', 'revision'])
       OR OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL OR NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'release grant is immutable and single-use'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER release_grants_guard BEFORE UPDATE ON release_grants
    FOR EACH ROW EXECUTE FUNCTION pa_release_grants_guard();

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md)
------------------------------------------------------------------------------
GRANT SELECT, INSERT ON runs TO pa_api, pa_worker;
GRANT UPDATE (status, revision, cancel_requested_at, updated_at) ON runs TO pa_api;
GRANT UPDATE (status, revision, terminal_reason, outcome_ref, updated_at) ON runs TO pa_worker;
GRANT SELECT ON runs TO pa_broker;

GRANT SELECT ON run_steps TO pa_api;
GRANT SELECT, INSERT ON run_steps TO pa_worker;
GRANT UPDATE (status, checkpoint_ref, response_ref, attempt_generation, committed_at, updated_at)
    ON run_steps TO pa_worker;

-- API writes the root outbox atomically with the run; it never reads/leases it.
GRANT INSERT ON outbox TO pa_api, pa_broker;
GRANT SELECT, INSERT ON outbox TO pa_worker;
GRANT UPDATE (attempts, available_at, lease_until, lease_owner, delivered_at, quarantined_at)
    ON outbox TO pa_worker;

GRANT SELECT, INSERT ON inbox TO pa_worker, pa_broker;

GRANT SELECT, INSERT ON context_items TO pa_api, pa_worker;
GRANT SELECT ON context_items TO pa_broker;
GRANT SELECT, INSERT ON provenance_edges TO pa_api, pa_worker;
GRANT SELECT ON context_snapshots TO pa_api;
GRANT SELECT, INSERT ON context_snapshots TO pa_worker;
GRANT UPDATE (invalidated_at) ON context_snapshots TO pa_worker;

GRANT SELECT, INSERT ON sink_policies TO pa_api;
GRANT SELECT ON sink_policies TO pa_worker, pa_broker;

GRANT SELECT, INSERT ON release_grants TO pa_api;
GRANT SELECT ON release_grants TO pa_worker, pa_broker;
GRANT UPDATE (consumed_at, revision) ON release_grants TO pa_worker, pa_broker;

GRANT SELECT ON runs, run_steps, outbox, inbox, context_items, provenance_edges, context_snapshots,
    sink_policies, release_grants TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when M03 tables hold data.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM runs) OR EXISTS (SELECT 1 FROM outbox) OR EXISTS (SELECT 1 FROM inbox)
       OR EXISTS (SELECT 1 FROM context_items) OR EXISTS (SELECT 1 FROM sink_policies)
       OR EXISTS (SELECT 1 FROM release_grants) THEN
        RAISE EXCEPTION 'refusing M03 down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE release_grants;
DROP FUNCTION pa_release_grants_guard();
DROP TABLE sink_policies;
DROP TABLE context_snapshots;
DROP FUNCTION pa_context_snapshots_guard();
DROP TABLE provenance_edges;
DROP TABLE context_items;
DROP TABLE inbox;
DROP TABLE outbox;
ALTER TABLE policy_decisions DROP CONSTRAINT policy_decisions_run_fkey;
ALTER TABLE artifacts DROP CONSTRAINT artifacts_run_fkey;
DROP TABLE run_steps;
DROP TABLE runs;
