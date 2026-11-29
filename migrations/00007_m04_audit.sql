-- M04 (W0-03b) — per-owner append-only audit hash chain used by the action
-- claim and approval decision transactions (lock order ... -> audit head/outbox).
--
-- Owners (docs/architecture/migrations.md stage M04):
--   PA-18: audit_log, audit_head
--
-- Scope note: migrations.md lists "PA-18 budget/allocations/prices/cost/audit"
-- under M04. Only the audit tables are needed by M04 (claim/decision append
-- audit atomically); no M04 table references a budget table. The budget
-- tables (budget_accounts, budget_reservations, reservation_allocations,
-- child_allocations, price_versions, cost_events, model_execution_leases) and
-- their reservation logic belong to W0-05b and are intentionally NOT created
-- here, so their schema lands together with the code and tests that use it
-- (a later migration version > 00008). Off-host anchoring, tamper
-- verification at scale and telemetry are W0-05c.
--
-- Chain: row_hash = SHA-256 over the canonical encoding (internal/canonical,
-- version 1) of {owner, seq, prev_hash, event fields}; computed by
-- internal/audit. The DB enforces seq contiguity, immutability and that the
-- head always names the latest row; it cannot recompute the hash (no
-- canonical encoder in SQL), so tamper detection by recomputation is the
-- application verifier's job. Tamper-evident, not root-proof.

-- +goose Up

CREATE TABLE audit_log (
    owner_id         pa_id       NOT NULL REFERENCES users (id),
    seq              bigint      NOT NULL CHECK (seq >= 1),
    actor_id         pa_id       NULL,
    actor_role       text        NOT NULL CHECK (actor_role IN ('api', 'broker', 'worker', 'supervisor')),
    action           pa_ident    NOT NULL,
    target_type      pa_ident    NOT NULL,
    target_id        pa_id       NOT NULL,
    reason_code      pa_ident    NOT NULL,
    correlation_id   pa_id       NOT NULL,
    policy_revision  pa_revision NULL,
    safe_details     jsonb       NOT NULL CHECK (jsonb_typeof(safe_details) = 'object' AND octet_length(safe_details::text) <= 2048),
    prev_hash        pa_digest   NULL,
    row_hash         pa_digest   NOT NULL,
    encoding_version integer     NOT NULL CHECK (encoding_version = 1),
    at               timestamptz NOT NULL,
    PRIMARY KEY (owner_id, seq),
    FOREIGN KEY (owner_id, actor_id) REFERENCES users (owner_id, id),
    CHECK ((seq = 1) = (prev_hash IS NULL))
);
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- +goose StatementBegin
CREATE FUNCTION pa_audit_log_insert_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    h record;
BEGIN
    -- The appender must hold the head row lock; the new row extends the head.
    SELECT seq, hash INTO h FROM audit_head WHERE owner_id = NEW.owner_id;
    IF NOT FOUND THEN
        IF NEW.seq <> 1 THEN
            RAISE EXCEPTION 'audit chain must start at seq 1'
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    ELSIF NEW.seq <> h.seq + 1 OR NEW.prev_hash IS DISTINCT FROM h.hash THEN
        RAISE EXCEPTION 'audit row does not extend the chain head'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_log_insert_guard BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION pa_audit_log_insert_guard();

CREATE TABLE audit_head (
    owner_id   pa_id       PRIMARY KEY REFERENCES users (id),
    seq        bigint      NOT NULL CHECK (seq >= 1),
    hash       pa_digest   NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (owner_id, seq) REFERENCES audit_log (owner_id, seq)
);

-- +goose StatementBegin
CREATE FUNCTION pa_audit_head_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit head cannot be deleted'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.owner_id <> OLD.owner_id OR NEW.seq <> OLD.seq + 1) THEN
        RAISE EXCEPTION 'audit head advances by exactly one row'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' AND NEW.seq <> 1 THEN
        RAISE EXCEPTION 'audit head starts at seq 1'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM audit_log l WHERE l.owner_id = NEW.owner_id AND l.seq = NEW.seq AND l.row_hash = NEW.hash) THEN
        RAISE EXCEPTION 'audit head must name the latest row hash'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_head_guard BEFORE INSERT OR UPDATE OR DELETE ON audit_head
    FOR EACH ROW EXECUTE FUNCTION pa_audit_head_guard();

------------------------------------------------------------------------------
-- Grants. Appenders lock the head (FOR UPDATE needs UPDATE privilege) and
-- insert rows; no runtime role can read back or modify the log except
-- pa_backup (read) — verification runs with backup/admin identity.
------------------------------------------------------------------------------
GRANT INSERT ON audit_log TO pa_api, pa_broker;
GRANT SELECT (owner_id, seq, row_hash) ON audit_log TO pa_api, pa_broker;
GRANT SELECT, INSERT ON audit_head TO pa_api, pa_broker;
GRANT UPDATE (seq, hash, updated_at) ON audit_head TO pa_api, pa_broker;
GRANT SELECT ON audit_log, audit_head TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when the audit chain holds rows.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_log) THEN
        RAISE EXCEPTION 'refusing M04 (00007) down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE audit_head;
DROP FUNCTION pa_audit_head_guard();
DROP TABLE audit_log;
DROP FUNCTION pa_audit_log_insert_guard();
