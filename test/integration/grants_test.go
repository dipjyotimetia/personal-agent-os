//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

var runtimeRoles = []string{"pa_api", "pa_worker", "pa_broker", "pa_supervisor", "pa_backup"}

// TestPA01_A04_RuntimeDDLDenied: no runtime role can create, alter, drop or
// truncate objects, create temp tables, or use schema public (42501).
func TestPA01_A04_RuntimeDDLDenied(t *testing.T) {
	d := newDB(t, 0)
	for _, r := range runtimeRoles {
		c := d.conn(r)
		for _, stmt := range []string{
			`CREATE TABLE pa.evil (x int)`,
			`CREATE TABLE public.evil (x int)`,
			`CREATE TEMP TABLE evil (x int)`,
			`CREATE FUNCTION pa.evil() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
			`CREATE SCHEMA evil`,
			`DROP TABLE pa.runs`,
			`ALTER TABLE pa.runs ADD COLUMN evil int`,
			`ALTER TABLE pa.feature_gates DROP CONSTRAINT feature_gates_permanently_disabled`,
			`TRUNCATE pa.outbox`,
			`CREATE INDEX evil ON pa.runs (id)`,
			`SET ROLE pa_migrator`,
		} {
			wantState(t, execAs(c, stmt), "42501", r+": "+stmt)
		}
	}
}

// TestPA01_A04_WorkerSecretReadsDenied: worker, broker, supervisor cannot
// read passkey credential material, auth session token hashes or owner
// profile columns; the API (positive control) can.
func TestPA01_A04_WorkerSecretReadsDenied(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	seedOwner(t, d)
	for _, r := range []string{"pa_worker", "pa_broker", "pa_supervisor"} {
		c := d.conn(r)
		for _, q := range []string{
			`SELECT token_hash FROM auth_sessions`,
			`SELECT csrf_binding FROM auth_sessions`,
			`SELECT count(*) FROM auth_sessions`,
			`SELECT credential_id, public_key FROM passkeys`,
			`SELECT display_name FROM users`,
			`SELECT * FROM users`,
		} {
			wantState(t, execAs(c, q), "42501", r+": "+q)
		}
	}
	// Worker may read only the non-sensitive user columns it needs.
	mustExec(t, d.conn("pa_worker"), `SELECT id, owner_id, timezone, state FROM users`)
	api := d.conn("pa_api")
	var n int
	if err := api.QueryRow(ctx, `SELECT count(token_hash) FROM auth_sessions`).Scan(&n); err != nil {
		t.Fatalf("api positive control: %v", err)
	}
}

// TestPA01_A04_BackupReadOnly: pa_backup can read every application table
// and write none.
func TestPA01_A04_BackupReadOnly(t *testing.T) {
	d := newDB(t, 0)
	o := seedOwner(t, d)
	c := d.conn("pa_backup")
	for _, tbl := range expectedTables {
		mustExec(t, c, fmt.Sprintf(`SELECT count(*) FROM %s`, tbl))
	}
	wantState(t, execAs(c, `INSERT INTO users (id, owner_id, display_name, timezone, state, revision)
		VALUES ($1, $1, 'x', 'UTC', 'active', 1)`, id()), "42501", "backup insert")
	wantState(t, execAs(c, `UPDATE runs SET status = 'failed' WHERE id = $1`, o.Run), "42501", "backup update")
	wantState(t, execAs(c, `DELETE FROM outbox`), "42501", "backup delete")
	wantState(t, execAs(c, `UPDATE system_state SET halted = false`), "42501", "backup resume")
}

// TestPA01_A04_ImmutableRowsProtected: immutable columns are protected by
// column grants for runtime roles (42501) and by triggers for everyone,
// including the table owner/superuser (23000).
func TestPA01_A04_ImmutableRowsProtected(t *testing.T) {
	d := newDB(t, 0)
	o := seedOwner(t, d)
	api, worker, broker, adm := d.conn("pa_api"), d.conn("pa_worker"), d.conn("pa_broker"), d.admin()

	wantState(t, execAs(api, `UPDATE artifact_blobs SET storage_key = 'x' WHERE digest = $1`, o.BlobDigest), "42501", "api blob key edit")
	wantState(t, execAs(adm, `UPDATE artifact_blobs SET size_bytes = 99 WHERE digest = $1`, o.BlobDigest), "23000", "admin blob size edit")
	wantState(t, execAs(worker, `UPDATE artifacts SET labels = '{}' WHERE id = $1`, o.Artifact), "42501", "worker label downgrade")
	wantState(t, execAs(adm, `UPDATE artifacts SET labels = $2 WHERE id = $1`, o.Artifact,
		strings.Replace(labelsJSON, "personal", "public", 1)), "23000", "admin label downgrade")
	wantState(t, execAs(adm, `UPDATE bot_revisions SET data_scope = '{"all":true}' WHERE id = $1`, o.BotRev), "23000", "admin bot revision edit")
	wantState(t, execAs(api, `UPDATE bot_revisions SET data_scope = '{}' WHERE id = $1`, o.BotRev), "42501", "api bot revision edit")
	wantState(t, execAs(adm, `UPDATE context_items SET tainted = false WHERE id = $1`, o.Item), "23000", "admin context item edit")
	wantState(t, execAs(worker, `DELETE FROM context_items WHERE id = $1`, o.Item), "42501", "worker context item delete")
	wantState(t, execAs(worker, `DELETE FROM provenance_edges`), "42501", "worker edge delete")
	mustExec(t, worker, `INSERT INTO policy_decisions (id, owner_id, run_id, effect, reason_code, policy_revision, correlation_id)
		VALUES ($1, $2, $3, 'ask', 'needs_approval', 1, $4)`, id(), o.ID, o.Run, id())
	wantState(t, execAs(adm, `DELETE FROM policy_decisions`), "23000", "admin decision delete")
	wantState(t, execAs(worker, `UPDATE policy_decisions SET effect = 'allow'`), "42501", "worker decision upgrade")

	// Release grant: single use.
	g := id()
	mustExec(t, api, `INSERT INTO release_grants (id, owner_id, input_ref, digest, sink_kind, target_id, purpose, max_label,
		policy_revision, expires_at, revision) VALUES ($1, $2, $3, $4, 'email', $5, 'reply', 'personal', 1, now() + interval '1 hour', 1)`,
		g, o.ID, o.Artifact, o.BlobDigest, id())
	mustExec(t, broker, `UPDATE release_grants SET consumed_at = now(), revision = revision + 1 WHERE id = $1 AND consumed_at IS NULL`, g)
	wantState(t, execAs(broker, `UPDATE release_grants SET consumed_at = now(), revision = revision + 1 WHERE id = $1`, g), "23000", "release grant reuse")
	wantState(t, execAs(broker, `UPDATE release_grants SET sink_kind = 'sms' WHERE id = $1`, g), "42501", "broker retarget grant")
	wantState(t, execAs(adm, `UPDATE release_grants SET purpose = 'other', revision = revision + 1 WHERE id = $1`, g), "23000", "admin retarget grant")

	// Inbox rows are append-only.
	mustExec(t, worker, `INSERT INTO inbox (consumer, event_id) VALUES ('relay', $1)`, id())
	wantState(t, execAs(adm, `UPDATE inbox SET consumer = 'other'`), "23000", "admin inbox edit")
}

// TestPA01_A04_GrantInventory: catalog-level least-privilege inventory.
func TestPA01_A04_GrantInventory(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	adm := d.admin()
	q := func(sql string, args ...any) []string {
		t.Helper()
		rows, err := adm.Query(ctx, sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		v, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := q(`SELECT grantee || ' ' || privilege_type || ' ' || table_name FROM information_schema.role_table_grants
		WHERE table_schema = 'pa' AND grantee = ANY($1) AND privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE')`, runtimeRoles); len(v) > 0 {
		t.Errorf("runtime roles hold DELETE/TRUNCATE/REFERENCES/TRIGGER: %v", v)
	}
	if v := q(`SELECT grantee || ' ' || privilege_type || ' ' || table_name FROM information_schema.role_table_grants
		WHERE table_schema = 'pa' AND grantee = 'pa_backup' AND privilege_type <> 'SELECT'`); len(v) > 0 {
		t.Errorf("pa_backup holds write privileges: %v", v)
	}
	if v := q(`SELECT grantee || ' ' || privilege_type || ' ' || table_name FROM information_schema.role_table_grants
		WHERE table_schema = 'pa' AND grantee = 'PUBLIC'`); len(v) > 0 {
		t.Errorf("PUBLIC holds table privileges: %v", v)
	}
	if v := q(`SELECT r FROM unnest($1::text[]) r WHERE has_schema_privilege(r, 'pa', 'CREATE')
		OR has_schema_privilege(r, 'public', 'CREATE') OR has_schema_privilege(r, 'public', 'USAGE')
		OR has_database_privilege(r, current_database(), 'CREATE') OR has_database_privilege(r, current_database(), 'TEMP')`,
		runtimeRoles); len(v) > 0 {
		t.Errorf("runtime roles with CREATE/TEMP/public usage: %v", v)
	}
	if v := q(`SELECT rolname FROM pg_roles WHERE rolname LIKE 'pa\_%' AND (rolcanlogin OR rolsuper OR rolcreaterole
		OR rolcreatedb OR rolbypassrls OR rolreplication)`); len(v) > 0 {
		t.Errorf("group roles with login/elevated attributes: %v", v)
	}
	if v := q(`SELECT r FROM unnest($1::text[]) r WHERE pg_has_role(r, 'pa_migrator', 'MEMBER')`, runtimeRoles); len(v) > 0 {
		t.Errorf("runtime roles are members of pa_migrator: %v", v)
	}
	if v := q(`SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'pa'::regnamespace AND c.relkind IN ('r','i','S','v','m')
		AND pg_get_userbyid(c.relowner) <> 'pa_migrator'`); len(v) > 0 {
		t.Errorf("objects not owned by pa_migrator: %v", v)
	}
	if v := q(`SELECT t FROM unnest($1::text[]) t WHERE NOT has_table_privilege('pa_backup', 'pa.' || t, 'SELECT')`, expectedTables); len(v) > 0 {
		t.Errorf("pa_backup cannot read: %v", v)
	}
	for _, r := range []string{"pa_worker", "pa_broker", "pa_supervisor"} {
		for _, tc := range [][2]string{{"auth_sessions", "token_hash"}, {"auth_sessions", "csrf_binding"},
			{"passkeys", "credential_id"}, {"passkeys", "public_key"}, {"users", "display_name"}} {
			var ok bool
			if err := adm.QueryRow(ctx, `SELECT has_column_privilege($1, 'pa.' || $2, $3, 'SELECT')`, r, tc[0], tc[1]).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Errorf("%s can SELECT %s.%s", r, tc[0], tc[1])
			}
		}
	}
}

// TestPA02_OutboxSkipLockedClaims: concurrent relays claiming with FOR
// UPDATE SKIP LOCKED never claim the same row and together claim all rows;
// duplicate event_id and duplicate inbox (consumer, event_id) are rejected.
func TestPA02_OutboxSkipLockedClaims(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	o := seedOwner(t, d)
	api := d.conn("pa_api")
	const n = 60
	ev := id()
	for i := 0; i < n; i++ {
		e := id()
		if i == 0 {
			e = ev
		}
		mustExec(t, api, `INSERT INTO outbox (id, owner_id, event_id, event_type, schema_version, aggregate_id, revision,
			correlation_id, envelope, restore_epoch, halt_generation) VALUES ($1, $2, $3, 'run.created', 1, $4, 1, $5, '{}', 0, 0)`,
			id(), o.ID, e, o.Run, id())
	}
	wantState(t, execAs(api, `INSERT INTO outbox (id, owner_id, event_id, event_type, schema_version, aggregate_id, revision,
		correlation_id, envelope, restore_epoch, halt_generation) VALUES ($1, $2, $3, 'run.created', 1, $4, 1, $5, '{}', 0, 0)`,
		id(), o.ID, ev, o.Run, id()), "23505", "duplicate outbox event_id")
	wantState(t, execAs(api, `SELECT id FROM outbox`), "42501", "api reads outbox")

	const workers = 4
	claimed := make([][]string, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		c := d.conn("pa_worker")
		wg.Add(1)
		go func(w int, c *pgx.Conn) {
			defer wg.Done()
			<-start
			owner := fmt.Sprintf("relay-%d", w)
			for {
				tx, err := c.Begin(ctx)
				if err != nil {
					errs <- err
					return
				}
				rows, err := tx.Query(ctx, `SELECT id::text FROM outbox
					WHERE delivered_at IS NULL AND quarantined_at IS NULL AND available_at <= now()
					  AND (lease_until IS NULL OR lease_until < now())
					ORDER BY available_at, id LIMIT 3 FOR UPDATE SKIP LOCKED`)
				if err != nil {
					errs <- err
					_ = tx.Rollback(ctx)
					return
				}
				ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					errs <- err
					_ = tx.Rollback(ctx)
					return
				}
				if len(ids) == 0 {
					_ = tx.Rollback(ctx)
					return
				}
				if _, err := tx.Exec(ctx, `UPDATE outbox SET lease_owner = $1, lease_until = now() + interval '5 minutes',
					attempts = attempts + 1 WHERE id = ANY($2::uuid[])`, owner, ids); err != nil {
					errs <- err
					_ = tx.Rollback(ctx)
					return
				}
				if err := tx.Commit(ctx); err != nil {
					errs <- err
					return
				}
				claimed[w] = append(claimed[w], ids...)
			}
		}(w, c)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("relay: %v", err)
	}
	seen := map[string]int{}
	for w, ids := range claimed {
		for _, i := range ids {
			if prev, dup := seen[i]; dup {
				t.Fatalf("row %s claimed by relay %d and %d", i, prev, w)
			}
			seen[i] = w
		}
	}
	if len(seen) != n {
		t.Fatalf("claimed %d rows, want %d", len(seen), n)
	}
	var multi int
	if err := d.admin().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE attempts <> 1`).Scan(&multi); err != nil || multi != 0 {
		t.Fatalf("rows claimed more than once: %d (err %v)", multi, err)
	}
	t.Logf("claims per relay: %d %d %d %d", len(claimed[0]), len(claimed[1]), len(claimed[2]), len(claimed[3]))

	w := d.conn("pa_worker")
	mustExec(t, w, `INSERT INTO inbox (consumer, event_id) VALUES ('notifier', $1)`, ev)
	wantState(t, execAs(w, `INSERT INTO inbox (consumer, event_id) VALUES ('notifier', $1)`, ev), "23505", "duplicate inbox")
	mustExec(t, w, `INSERT INTO inbox (consumer, event_id) VALUES ('indexer', $1)`, ev) // other consumer ok
}
