-- M02 (W0-01c) — bot identity and immutable blob/artifact/ref base.
--
-- Owners (docs/architecture/migrations.md stage M02):
--   PA-17: artifact_blobs (GLOBAL), artifacts, artifact_refs
--   PA-15: bots, bot_revisions
-- Deferred FKs now possible and added here:
--   sessions(owner_id, bot_id)             -> bots(owner_id, id)        (PA-16 x PA-15)
--   policy_revisions(owner_id, policy_ref) -> artifacts(owner_id, id)   (PA-01 x PA-17)
-- Still deferred (nullable columns, no FK yet):
--   artifacts.run_id                     -> runs                 (M03, added in 00003)
--   artifacts.lineage_ref                -> PA-04 lineage record (M03+, typed polymorphic, app-validated)
--   bot_revisions.model_policy_revision  -> PA-03 model policy   (M05)
--   bot_revisions.approval_action_id     -> PA-07/PA-06 actions  (M04)
-- artifact_refs.subject_(type,id) is a typed polymorphic reference validated
-- transactionally by the application (contracts.md); owner equality with the
-- artifact is enforced by the composite FK.

-- +goose Up

------------------------------------------------------------------------------
-- PA-17 artifact base
------------------------------------------------------------------------------

-- artifact_blobs: GLOBAL (exempt from owner scope): content-addressed bytes
-- shared by digest. A blob grants no access; access is always via an owner
-- artifacts row (migrations.md "Global blobs don't grant owner access").
-- digest/size_bytes/storage_key are immutable (column grants + trigger).
CREATE TABLE artifact_blobs (
    digest      pa_digest   PRIMARY KEY,
    size_bytes  bigint      NOT NULL CHECK (size_bytes >= 0),
    storage_key text        NOT NULL UNIQUE CHECK (storage_key ~ '^[a-z0-9/]{1,200}$'),
    state       text        NOT NULL CHECK (state IN ('quarantine', 'ready', 'corrupt', 'deleting')),
    verified_at timestamptz NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (state <> 'ready' OR verified_at IS NOT NULL)
);

-- +goose StatementBegin
CREATE FUNCTION pa_artifact_blobs_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.digest <> OLD.digest OR NEW.size_bytes <> OLD.size_bytes
       OR NEW.storage_key <> OLD.storage_key OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'artifact blob identity is immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER artifact_blobs_guard BEFORE UPDATE ON artifact_blobs
    FOR EACH ROW EXECUTE FUNCTION pa_artifact_blobs_guard();

-- artifacts: owner-scoped immutable reference to a blob. Content identity
-- (owner, blob_digest, media_type, labels, sources) never changes; a new
-- content version is a new row. Only state/revision/updated_at move.
CREATE TABLE artifacts (
    id                 pa_id       PRIMARY KEY,
    owner_id           pa_id       NOT NULL REFERENCES users (id),
    blob_digest        pa_digest   NOT NULL REFERENCES artifact_blobs (digest),
    run_id             pa_id       NULL, -- composite FK -> runs added in M03 (00003)
    media_type         text        NOT NULL CHECK (media_type ~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$'),
    display_name       text        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 255),
    labels             jsonb       NOT NULL CHECK (pa_labels_valid(labels)),
    lineage_ref        pa_id       NULL, -- TODO(M03+, PA-04): typed lineage reference, app-validated
    source_context_ids pa_id[]     NOT NULL DEFAULT '{}',
    access_scope       jsonb       NOT NULL CHECK (jsonb_typeof(access_scope) = 'object'),
    state              text        NOT NULL CHECK (state IN ('quarantine', 'active', 'retracted', 'deleted')),
    revision           pa_revision NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    -- Lets references pin the exact content digest (context_items, release_grants).
    UNIQUE (owner_id, id, blob_digest),
    CHECK (array_position(source_context_ids, NULL) IS NULL)
);

-- +goose StatementBegin
CREATE FUNCTION pa_artifacts_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.owner_id <> OLD.owner_id OR NEW.blob_digest <> OLD.blob_digest
       OR NEW.run_id IS DISTINCT FROM OLD.run_id OR NEW.media_type <> OLD.media_type
       OR NEW.labels <> OLD.labels OR NEW.source_context_ids <> OLD.source_context_ids
       OR NEW.lineage_ref IS DISTINCT FROM OLD.lineage_ref OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'artifact content identity is immutable'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER artifacts_guard BEFORE UPDATE ON artifacts
    FOR EACH ROW EXECUTE FUNCTION pa_artifacts_guard();

-- artifact_refs: owner-scoped retention references (subject keeps artifact alive).
CREATE TABLE artifact_refs (
    id              pa_id       PRIMARY KEY,
    owner_id        pa_id       NOT NULL,
    artifact_id     pa_id       NOT NULL,
    subject_type    pa_ident    NOT NULL,
    subject_id      pa_id       NOT NULL,
    purpose         pa_ident    NOT NULL,
    retention_until timestamptz NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (artifact_id, subject_type, subject_id, purpose),
    FOREIGN KEY (owner_id, artifact_id) REFERENCES artifacts (owner_id, id)
);

------------------------------------------------------------------------------
-- PA-15 bot identity
------------------------------------------------------------------------------

CREATE TABLE bots (
    id              pa_id       PRIMARY KEY,
    owner_id        pa_id       NOT NULL REFERENCES users (id),
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    active_revision pa_revision NULL,
    is_primary      boolean     NOT NULL DEFAULT false,
    state           text        NOT NULL CHECK (state IN ('active', 'disabled', 'retired')),
    revision        pa_revision NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (owner_id, name),
    CHECK (state <> 'active' OR active_revision IS NOT NULL)
);
-- One primary bot per owner.
CREATE UNIQUE INDEX bots_one_primary ON bots (owner_id) WHERE is_primary;

-- bot_revisions: immutable (append-only). Persona is an owner artifact.
CREATE TABLE bot_revisions (
    id                    pa_id       PRIMARY KEY,
    owner_id              pa_id       NOT NULL,
    bot_id                pa_id       NOT NULL,
    revision              pa_revision NOT NULL,
    persona_ref           pa_id       NOT NULL,
    model_policy_revision pa_revision NULL, -- TODO(M05, PA-03): FK -> model policy revisions
    data_scope            jsonb       NOT NULL CHECK (jsonb_typeof(data_scope) = 'object'),
    approval_action_id    pa_id       NULL, -- TODO(M04, PA-07/PA-06): composite FK -> actions; NOT NULL before gate
    created_at            timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_id, id),
    UNIQUE (bot_id, revision),
    UNIQUE (owner_id, bot_id, revision),
    FOREIGN KEY (owner_id, bot_id) REFERENCES bots (owner_id, id),
    FOREIGN KEY (owner_id, persona_ref) REFERENCES artifacts (owner_id, id)
);
CREATE TRIGGER bot_revisions_append_only BEFORE UPDATE OR DELETE ON bot_revisions
    FOR EACH ROW EXECUTE FUNCTION pa_forbid_mutation();

-- bots.active_revision -> bot_revisions: circular with bot_revisions.bot_id,
-- so DEFERRABLE INITIALLY DEFERRED (bot + first revision in one transaction).
ALTER TABLE bots ADD CONSTRAINT bots_active_revision_fkey
    FOREIGN KEY (owner_id, id, active_revision) REFERENCES bot_revisions (owner_id, bot_id, revision)
    DEFERRABLE INITIALLY DEFERRED;

------------------------------------------------------------------------------
-- Deferred FKs whose targets now exist. NOT VALID + VALIDATE: existing rows
-- are checked; a dangling reference fails the migration (never bypassed).
------------------------------------------------------------------------------
ALTER TABLE sessions ADD CONSTRAINT sessions_bot_fkey
    FOREIGN KEY (owner_id, bot_id) REFERENCES bots (owner_id, id) NOT VALID;
ALTER TABLE sessions VALIDATE CONSTRAINT sessions_bot_fkey;

ALTER TABLE policy_revisions ADD CONSTRAINT policy_revisions_policy_ref_fkey
    FOREIGN KEY (owner_id, policy_ref) REFERENCES artifacts (owner_id, id) NOT VALID;
ALTER TABLE policy_revisions VALIDATE CONSTRAINT policy_revisions_policy_ref_fkey;

------------------------------------------------------------------------------
-- Grants (docs/architecture/role-grants.md)
------------------------------------------------------------------------------
GRANT SELECT, INSERT ON artifact_blobs TO pa_api, pa_worker;
GRANT UPDATE (state, verified_at) ON artifact_blobs TO pa_api, pa_worker;
GRANT SELECT ON artifact_blobs TO pa_broker;

GRANT SELECT, INSERT ON artifacts TO pa_api, pa_worker;
GRANT UPDATE (state, revision, updated_at) ON artifacts TO pa_api, pa_worker;
GRANT SELECT ON artifacts TO pa_broker;

GRANT SELECT, INSERT ON artifact_refs TO pa_api, pa_worker;

GRANT SELECT, INSERT ON bots TO pa_api;
GRANT UPDATE (active_revision, is_primary, state, revision, updated_at) ON bots TO pa_api;
GRANT SELECT ON bots TO pa_worker;

GRANT SELECT, INSERT ON bot_revisions TO pa_api;
GRANT SELECT ON bot_revisions TO pa_worker;

GRANT SELECT ON artifact_blobs, artifacts, artifact_refs, bots, bot_revisions TO pa_backup;

-- +goose Down
-- DEV ONLY (see 00001 header): refuses when M02 tables hold data.

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM artifact_blobs) OR EXISTS (SELECT 1 FROM artifacts)
       OR EXISTS (SELECT 1 FROM bots) THEN
        RAISE EXCEPTION 'refusing M02 down migration: tables contain data (dev-only down)';
    END IF;
END
$$;
-- +goose StatementEnd

ALTER TABLE policy_revisions DROP CONSTRAINT policy_revisions_policy_ref_fkey;
ALTER TABLE sessions DROP CONSTRAINT sessions_bot_fkey;
ALTER TABLE bots DROP CONSTRAINT bots_active_revision_fkey;
DROP TABLE bot_revisions;
DROP TABLE bots;
DROP TABLE artifact_refs;
DROP TABLE artifacts;
DROP FUNCTION pa_artifacts_guard();
DROP TABLE artifact_blobs;
DROP FUNCTION pa_artifact_blobs_guard();
