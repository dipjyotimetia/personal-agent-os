//go:build integration

package integration

import (
	"context"
	"slices"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

var expectedTables = []string{
	// M01
	"users", "passkeys", "auth_sessions", "sessions", "policy_revisions", "feature_gates",
	"policy_decisions", "system_state", "restore_epochs",
	// M02
	"artifact_blobs", "artifacts", "artifact_refs", "bots", "bot_revisions",
	// M03
	"runs", "run_steps", "outbox", "inbox", "context_items", "provenance_edges",
	"context_snapshots", "sink_policies", "release_grants",
	// M04 (00005-00007, W0-03)
	"capability_manifests", "manifest_reviews", "bot_capabilities", "capability_leases", "actions",
	"action_attempts", "reconciliation_observations", "approvals", "webauthn_challenges", "rules", "drafts",
	"draft_revisions", "audit_log", "audit_head",
	// M05 (00008, W0-04)
	"sandbox_profiles", "sandbox_leases", "sandbox_events",
}

// latestVersion is the newest embedded migration (00004 unused; 00005-00007 are M04, W0-03).
const latestVersion = 8

func appTables(t *testing.T, d *testDB) map[string]string {
	t.Helper()
	rows, err := d.admin().Query(context.Background(),
		`SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'pa' AND tablename <> $1`, store.VersionTable)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for rows.Next() {
		var n, o string
		if err := rows.Scan(&n, &o); err != nil {
			t.Fatal(err)
		}
		out[n] = o
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func gooseVersion(t *testing.T, d *testDB) (version int64, rows int) {
	t.Helper()
	err := d.admin().QueryRow(context.Background(),
		`SELECT coalesce(max(version_id), 0), count(*) FROM pa.goose_db_version WHERE is_applied`).Scan(&version, &rows)
	if err != nil {
		t.Fatal(err)
	}
	return version, rows
}

// TestW0_01c_CleanMigrateIdempotent: clean DB migrates to latest, every
// migration applied, exact table set owned by pa_migrator, re-run no-op.
func TestW0_01c_CleanMigrateIdempotent(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	st, err := store.Status(ctx, d.dsn("pa_migrator"))
	if err != nil {
		t.Fatal(err)
	}
	var versions []int64
	for _, s := range st {
		if !s.Applied {
			t.Errorf("migration %d (%s) not applied", s.Version, s.Source)
		}
		versions = append(versions, s.Version)
	}
	if !slices.Equal(versions, []int64{1, 2, 3, 5, 6, 7, 8}) {
		t.Fatalf("versions = %v, want [1 2 3 5 6 7 8]", versions)
	}
	v1, n1 := gooseVersion(t, d)

	tables := appTables(t, d)
	var names []string
	for n, o := range tables {
		names = append(names, n)
		if o != "pa_migrator" {
			t.Errorf("table %s owned by %s, want pa_migrator", n, o)
		}
	}
	slices.Sort(names)
	want := slices.Clone(expectedTables)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("tables = %v\nwant %v", names, want)
	}
	var publicTables int
	if err := d.admin().QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = 'public'`).Scan(&publicTables); err != nil {
		t.Fatal(err)
	}
	if publicTables != 0 {
		t.Errorf("%d tables leaked into schema public", publicTables)
	}

	if err := store.Migrate(ctx, d.dsn("pa_migrator")); err != nil {
		t.Fatalf("re-run migrate: %v", err)
	}
	if v2, n2 := gooseVersion(t, d); v2 != v1 || n2 != n1 {
		t.Fatalf("re-run changed version table: (%d,%d) -> (%d,%d)", v1, n1, v2, n2)
	}
	t.Logf("clean migrate: version %d, %d version rows, %d tables", v1, n1, len(names))
}

// TestW0_01c_MigrationMustRunAsMigrator: a runtime role cannot run
// migrations (it cannot SET ROLE pa_migrator), and M01 refuses a non-migrator.
func TestW0_01c_MigrationMustRunAsMigrator(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, -1)
	if err := store.Migrate(ctx, d.dsn("pa_api")); err == nil {
		t.Fatal("migrate as pa_api member succeeded")
	}
	if n := len(appTables(t, d)); n != 0 {
		t.Fatalf("%d tables created by a failed non-migrator run", n)
	}
}

// TestW0_01c_DevDownGuarded: the dev-only down path refuses when data
// exists; on an empty schema it rolls back fully and re-applies cleanly.
func TestW0_01c_DevDownGuarded(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	seedUser(t, d.conn("pa_api"))
	if err := store.MigrateDownTo(ctx, d.dsn("pa_migrator"), 0); err == nil {
		t.Fatal("down migration with live data succeeded")
	}
	if v, _ := gooseVersion(t, d); v != 1 {
		// M05, M04, M03 and M02 are empty and may roll back; M01 holds the user and must refuse.
		t.Fatalf("version after refused down = %d, want 1 (M01 kept)", v)
	}
	if _, ok := appTables(t, d)["users"]; !ok {
		t.Fatal("users table dropped despite data")
	}

	e := newDB(t, 0)
	if err := store.MigrateDownTo(ctx, e.dsn("pa_migrator"), 0); err != nil {
		t.Fatalf("down on empty schema: %v", err)
	}
	if n := len(appTables(t, e)); n != 0 {
		t.Fatalf("%d tables remain after full down", n)
	}
	if err := store.Migrate(ctx, e.dsn("pa_migrator")); err != nil {
		t.Fatalf("re-apply after down: %v", err)
	}
}

// TestW0_01c_UpgradeFromM01PreservesData: data written at schema version 1
// survives M02/M03, every constraint is validated afterwards.
func TestW0_01c_UpgradeFromM01PreservesData(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 1)
	api, sup := d.conn("pa_api"), d.conn("pa_supervisor")
	u := seedUser(t, api)
	sess, pk, as := id(), id(), id()
	mustExec(t, api, `INSERT INTO sessions (id, owner_id, title, state, revision) VALUES ($1, $2, 'pre-upgrade', 'active', 1)`, sess, u)
	mustExec(t, api, `INSERT INTO passkeys (id, owner_id, user_id, credential_id, public_key, sign_count, backup_eligible,
		backup_state, transports, label) VALUES ($1, $2, $2, $3, $4, 0, true, false, '["internal"]', 'synthetic key')`,
		pk, u, digest("cred-" + pk)[:16], []byte("synthetic-public-key"))
	mustExec(t, api, `INSERT INTO auth_sessions (id, owner_id, user_id, token_hash, csrf_binding, auth_method, uv_verified,
		auth_time, expires_at, last_seen_at) VALUES ($1, $2, $2, $3, $4, 'passkey', true, now(), now() + interval '1 hour', now())`,
		as, u, digest("tok-"+as), digest("csrf-"+as))
	decision := id()
	mustExec(t, api, `INSERT INTO policy_decisions (id, owner_id, effect, reason_code, correlation_id)
		VALUES ($1, $2, 'deny', 'policy_unavailable', $3)`, decision, u, id())
	mustExec(t, sup, `UPDATE system_state SET reason_code = 'pre_upgrade_check', revision = revision + 1, updated_at = now()`)

	if err := store.Migrate(ctx, d.dsn("pa_migrator")); err != nil {
		t.Fatalf("upgrade 1 -> latest: %v", err)
	}
	if v, _ := gooseVersion(t, d); v != latestVersion {
		t.Fatalf("version after upgrade = %d, want %d", v, latestVersion)
	}
	adm := d.admin()
	var n int
	if err := adm.QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE id = $1) + (SELECT count(*) FROM sessions WHERE id = $2 AND bot_id IS NULL)
		+ (SELECT count(*) FROM passkeys WHERE id = $3) + (SELECT count(*) FROM auth_sessions WHERE id = $4)
		+ (SELECT count(*) FROM policy_decisions WHERE id = $5)`, u, sess, pk, as, decision).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Fatalf("preserved rows = %d, want 5", n)
	}
	var reason string
	var rev int64
	if err := adm.QueryRow(ctx, `SELECT reason_code, revision FROM system_state`).Scan(&reason, &rev); err != nil {
		t.Fatal(err)
	}
	if reason != "pre_upgrade_check" || rev != 2 {
		t.Fatalf("system_state after upgrade = %s/%d", reason, rev)
	}
	var invalid []string
	rows, err := adm.Query(ctx, `SELECT conrelid::regclass::text || '.' || conname FROM pg_constraint
		WHERE connamespace = 'pa'::regnamespace AND NOT convalidated`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		invalid = append(invalid, s)
	}
	if len(invalid) > 0 {
		t.Fatalf("unvalidated constraints after upgrade: %v", invalid)
	}
	// New-stage behaviour works on upgraded data: attach a bot to the old session.
	o := seedOwner(t, d)
	if err := execAs(api, `UPDATE sessions SET bot_id = $1 WHERE id = $2`, o.Bot, sess); sqlstate(err) != "23503" {
		t.Fatalf("pre-upgrade session accepted another owner's bot: %v", err)
	}
}

// TestW0_01c_UpgradeDanglingRefFailsClosed: a deferred FK added by a later
// stage is validated, so a dangling pre-upgrade reference aborts the upgrade
// (transaction rolled back, version unchanged) instead of being bypassed.
func TestW0_01c_UpgradeDanglingRefFailsClosed(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 1)
	api := d.conn("pa_api")
	u := seedUser(t, api)
	mustExec(t, api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state)
		VALUES ($1, $2, 1, $3, $4, 'draft')`, id(), u, digest("p"), id())
	err := store.Migrate(ctx, d.dsn("pa_migrator"))
	if err == nil {
		t.Fatal("upgrade with dangling policy_ref succeeded")
	}
	if v, _ := gooseVersion(t, d); v != 1 {
		t.Fatalf("version after failed upgrade = %d, want 1", v)
	}
	if _, ok := appTables(t, d)["artifacts"]; ok {
		t.Fatal("M02 partially applied")
	}
	t.Logf("upgrade refused as expected: %v", err)
}
