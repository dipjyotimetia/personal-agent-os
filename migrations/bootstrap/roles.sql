-- Bootstrap: database roles and schema (W0-01c; PA-01 role matrix; ADR-001).
--
-- Run ONCE per database by a database administrator (superuser or a role
-- with CREATEROLE that owns the database) BEFORE `goose up`. It is
-- deliberately NOT a Goose migration: creating roles needs CREATEROLE, and
-- the migration identity (pa_migrator) must not hold CREATEROLE, SUPERUSER or
-- membership in any runtime role. Goose migrations then run as pa_migrator
-- and fail closed (M01 asserts current_user and role attributes) if this
-- script was not applied.
--
-- Idempotent: roles/schema are created if missing and their attributes are
-- re-asserted (an existing role with extra attributes is downgraded).
-- No LOGIN role and no password is created here; operators create LOGIN
-- members of these group roles (e.g. `CREATE ROLE api_login LOGIN IN ROLE
-- pa_api`) out of band. Never store their passwords in this repository.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['pa_migrator','pa_api','pa_worker','pa_broker','pa_supervisor','pa_backup']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN', r);
        END IF;
        EXECUTE format(
            'ALTER ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT', r);
    END LOOP;
END
$$;

-- Application schema, owned by the migration identity. Runtime roles get
-- USAGE (granted by M01), never CREATE.
CREATE SCHEMA IF NOT EXISTS pa AUTHORIZATION pa_migrator;
ALTER SCHEMA pa OWNER TO pa_migrator;
REVOKE ALL ON SCHEMA pa FROM PUBLIC;

-- No object creation in the public schema by anyone but its owner.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    -- No TEMP tables or implicit CONNECT for PUBLIC; only the group roles
    -- (and thus their LOGIN members) may connect.
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO pa_migrator, pa_api, pa_worker, pa_broker, pa_supervisor, pa_backup',
                   current_database());
    EXECUTE format('ALTER DATABASE %I SET search_path = pa', current_database());
END
$$;
