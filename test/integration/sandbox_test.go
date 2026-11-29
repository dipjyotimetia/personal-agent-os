//go:build integration

package integration

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

var sbxDigest = contracts.SHA256([]byte("synthetic sandbox template"))

func sbxProfiles() []sandbox.Profile {
	return sandbox.FixedProfiles(map[string]contracts.Digest{"base": sbxDigest})
}

// resume un-halts system_state as pa_supervisor at halt generation gen.
func setSandboxFence(t *testing.T, sup *pgx.Conn, halted bool, gen int64) {
	t.Helper()
	mustExec(t, sup, `UPDATE system_state SET halted = $1, mutation_enabled = NOT $1, halt_generation = $2,
		revision = revision + 1, reason_code = 'synthetic_test', updated_at = now()`, halted, gen)
}

func testLease(o owner, f contracts.Fence) sandbox.SandboxLease {
	now := time.Now().UTC()
	id := contracts.NewV7()
	return sandbox.SandboxLease{
		ID: id, OwnerID: contracts.MustParseUUID(o.ID), RunID: contracts.MustParseUUID(o.Run), ProfileID: sandbox.ProfileOfflineCode,
		ProfileRevision: 1, Domain: sandbox.DomainCode, TemplateDigest: sbxDigest, Instance: sandbox.InstancePrefix + id.String(),
		State: sandbox.StateProvisioning, Quota: sandbox.DefaultQuota, TTL: time.Minute, ExpiresAt: now.Add(time.Minute),
		Deadline: now.Add(30 * time.Minute), Fence: f, Generation: 1, LastHeartbeat: now,
	}
}

// TestPA08_A03_DBLeaseFenceAndConstraints: lease rows are bound to the DB
// fence at insert, CAS-updated, transition-guarded, immutable where
// required, owner-scoped and least-privilege.
func TestPA08_A03_DBLeaseFenceAndConstraints(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	o := seedOwner(t, d)
	other := seedOwner(t, d)
	supc, adm := d.conn("pa_supervisor"), d.admin()
	ps := sandbox.PGStore{DB: supc}
	for _, p := range sbxProfiles() {
		if err := ps.RegisterProfile(ctx, p); err != nil {
			t.Fatalf("register %s: %v", p.ID, err)
		}
		if err := ps.RegisterProfile(ctx, p); err != nil {
			t.Fatalf("re-register %s: %v", p.ID, err)
		}
	}
	drift := sbxProfiles()[0]
	drift.TemplateDigest = contracts.SHA256([]byte("tampered template"))
	if err := ps.RegisterProfile(ctx, drift); !errors.Is(err, sandbox.ErrProfileDrift) {
		t.Fatalf("drifted profile = %v, want ErrProfileDrift", err)
	}
	q := `{"cpu_millis":1000,"memory_bytes":536870912,"pids":128,"disk_bytes":209715200,"output_bytes":1048576,"wall_seconds":120}`
	wantState(t, execAs(supc, `INSERT INTO sandbox_profiles (id, revision, template_digest, domain, network_policy_ref, quota, enabled)
		VALUES ('auth_browser', 1, $1, 'auth', 'egress_get_head', $2, true)`, digest("a"), q), "23514", "enabled auth profile")
	wantState(t, execAs(supc, `INSERT INTO sandbox_profiles (id, revision, template_digest, domain, network_policy_ref, quota, enabled)
		VALUES ('online_code', 1, $1, 'code', 'egress_get_head', $2, true)`, digest("b"), q), "23514", "online code profile")
	for _, bad := range []string{`{}`, `{"cpu_millis":0,"memory_bytes":1,"pids":1,"disk_bytes":1,"output_bytes":1,"wall_seconds":1}`,
		`{"cpu_millis":1,"memory_bytes":1,"pids":1,"disk_bytes":209715201,"output_bytes":1,"wall_seconds":1}`,
		`{"cpu_millis":1.5,"memory_bytes":1,"pids":1,"disk_bytes":1,"output_bytes":1,"wall_seconds":1}`,
		`{"cpu_millis":"1","memory_bytes":1,"pids":1,"disk_bytes":1,"output_bytes":1,"wall_seconds":1}`,
		`{"cpu_millis":1,"memory_bytes":1,"pids":1,"disk_bytes":1,"output_bytes":1,"wall_seconds":1,"image":1}`, `[]`} {
		wantState(t, execAs(supc, `INSERT INTO sandbox_profiles (id, revision, template_digest, domain, network_policy_ref, quota)
			VALUES ('q_test', 1, $1, 'research', 'none', $2)`, digest("q"), bad), "23514", "quota "+bad)
	}
	wantState(t, execAs(adm, `UPDATE sandbox_profiles SET template_digest = $1 WHERE id = 'offline_code'`, digest("x")), "23000", "profile digest edit")

	// Halted initial state: insert denied even with the matching fence.
	if err := ps.Insert(ctx, testLease(o, contracts.Fence{})); !errors.Is(err, sandbox.ErrStaleFence) {
		t.Fatalf("insert while halted = %v, want ErrStaleFence", err)
	}
	setSandboxFence(t, supc, false, 1)
	if err := ps.Insert(ctx, testLease(o, contracts.Fence{HaltGeneration: 0})); !errors.Is(err, sandbox.ErrStaleFence) {
		t.Fatalf("insert with stale fence = %v", err)
	}
	cur := contracts.Fence{HaltGeneration: 1}
	l := testLease(o, cur)
	if err := ps.Insert(ctx, l); err != nil {
		t.Fatalf("insert current fence: %v", err)
	}
	var n int
	if err := adm.QueryRow(ctx, `SELECT count(*) FROM sandbox_leases WHERE restore_epoch = 0 AND halt_generation = 1`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("lease rows with current fence = %d (%v)", n, err)
	}

	// CAS update, transition guard, immutability.
	act := l
	act.State, act.Generation = sandbox.StateActive, 2
	if err := ps.Update(ctx, act, 1, "active", "started"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := ps.Update(ctx, act, 1, "active", "started"); !errors.Is(err, sandbox.ErrCASConflict) {
		t.Fatalf("stale CAS = %v", err)
	}
	back := act
	back.State, back.Generation = sandbox.StateProvisioning, 3
	if err := ps.Update(ctx, back, 2, "provisioning", "x"); sqlstate(err) != "23000" {
		t.Fatalf("active->provisioning = %v", err)
	}
	stopped := act
	stopped.State, stopped.Generation = sandbox.StateStopped, 3
	if err := ps.Update(ctx, stopped, 2, "stopped", "x"); sqlstate(err) != "23000" {
		t.Fatalf("active->stopped without stopping = %v", err)
	}
	exp := act
	exp.State, exp.Generation = sandbox.StateExpired, 3
	if err := ps.Update(ctx, exp, 2, "expired", "ttl_expired"); err != nil {
		t.Fatalf("expire: %v", err)
	}
	revive := exp
	revive.State, revive.Generation = sandbox.StateActive, 4
	if err := ps.Update(ctx, revive, 3, "active", "x"); sqlstate(err) != "23000" {
		t.Fatalf("terminal revive = %v", err)
	}
	wantState(t, execAs(supc, `UPDATE sandbox_leases SET owner_id = $1 WHERE id = $2`, other.ID, l.ID.String()), "42501", "supervisor owner edit")
	wantState(t, execAs(adm, `UPDATE sandbox_leases SET halt_generation = 9, generation = 99 WHERE id = $1`, l.ID.String()), "23000", "fence edit")
	wantState(t, execAs(supc, `DELETE FROM sandbox_leases WHERE id = $1`, l.ID.String()), "42501", "supervisor delete")
	wantState(t, execAs(adm, `DELETE FROM sandbox_events`), "23000", "event delete")
	wantState(t, execAs(adm, `UPDATE sandbox_events SET reason_code = 'forged'`), "23000", "event edit")
	if err := adm.QueryRow(ctx, `SELECT count(*) FROM sandbox_events WHERE lease_id = $1`, l.ID.String()).Scan(&n); err != nil || n != 3 {
		t.Fatalf("events = %d (%v), want provisioning+active+expired", n, err)
	}

	// Owner scope: a lease of owner A on owner B's run is rejected.
	x := testLease(o, cur)
	x.RunID = contracts.MustParseUUID(other.Run)
	if err := ps.Insert(ctx, x); sqlstate(err) != "23503" {
		t.Fatalf("cross-owner run = %v", err)
	}
	// Credentials never in code/research rows.
	y := testLease(o, cur)
	acct := contracts.NewV7()
	y.AccountID = &acct
	if err := ps.Insert(ctx, y); sqlstate(err) != "23514" {
		t.Fatalf("account on code lease = %v", err)
	}
	// Lease must match the registered profile revision, domain and digest.
	z := testLease(o, cur)
	z.TemplateDigest = contracts.SHA256([]byte("unregistered"))
	if err := ps.Insert(ctx, z); sqlstate(err) != "23503" {
		t.Fatalf("unregistered template digest = %v", err)
	}
	z = testLease(o, cur)
	z.Domain = sandbox.DomainResearch
	if err := ps.Insert(ctx, z); sqlstate(err) != "23503" {
		t.Fatalf("domain not matching profile = %v", err)
	}

	// Least privilege.
	broker := d.conn("pa_broker")
	if err := broker.QueryRow(ctx, `SELECT count(*) FROM sandbox_leases`).Scan(&n); err != nil {
		t.Fatalf("broker read: %v", err)
	}
	wantState(t, execAs(broker, `INSERT INTO sandbox_events (id, owner_id, lease_id, type, reason_code, generation)
		VALUES ($1, $2, $3, 'failed', 'forged', 9)`, id(), o.ID, l.ID.String()), "42501", "broker event insert")
	for _, r := range []string{"pa_api", "pa_worker"} {
		var cnt int
		err := d.conn(r).QueryRow(ctx, `SELECT count(*) FROM sandbox_leases`).Scan(&cnt)
		wantState(t, err, "42501", r+" lease read")
	}
}

// TestPA08_UpgradeFromM03PreservesData: an M03 database with data upgrades
// to 00008 and the new tables work against the pre-existing owner/run.
func TestPA08_UpgradeFromM03PreservesData(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 3)
	o := seedOwner(t, d)
	if err := store.Migrate(ctx, d.dsn("pa_migrator")); err != nil {
		t.Fatalf("upgrade 3 -> latest: %v", err)
	}
	if v, _ := gooseVersion(t, d); v != latestVersion {
		t.Fatalf("version = %d", v)
	}
	supc := d.conn("pa_supervisor")
	setSandboxFence(t, supc, false, 1)
	ps := sandbox.PGStore{DB: supc}
	if err := ps.RegisterProfile(ctx, sbxProfiles()[0]); err != nil {
		t.Fatal(err)
	}
	if err := ps.Insert(ctx, testLease(o, contracts.Fence{HaltGeneration: 1})); err != nil {
		t.Fatalf("lease on pre-upgrade run: %v", err)
	}
}

// TestPA08_A03_ConcurrentCASSingleWinner races two mirror updates from the
// same generation; exactly one wins.
func TestPA08_A03_ConcurrentCASSingleWinner(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	o := seedOwner(t, d)
	setSandboxFence(t, d.conn("pa_supervisor"), false, 1)
	ps := sandbox.PGStore{DB: d.conn("pa_supervisor")}
	if err := ps.RegisterProfile(ctx, sbxProfiles()[0]); err != nil {
		t.Fatal(err)
	}
	l := testLease(o, contracts.Fence{HaltGeneration: 1})
	if err := ps.Insert(ctx, l); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := mustConnect(t, d.dsn("pa_supervisor"))
			defer func() { _ = c.Close(ctx) }()
			nl := l
			nl.State, nl.Generation = sandbox.StateActive, 2
			nl.ExpiresAt = nl.ExpiresAt.Add(time.Duration(i) * time.Second)
			if err := (sandbox.PGStore{DB: c}).Update(ctx, nl, 1, "active", "race"); err == nil {
				wins.Add(1)
			} else if !errors.Is(err, sandbox.ErrCASConflict) && sqlstate(err) != "40001" {
				t.Errorf("racer %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("CAS winners = %d, want 1", wins.Load())
	}
}

// flakyDB wraps a DBTX and fails every call while down (DB outage).
type flakyDB struct {
	inner store.DBTX
	down  atomic.Bool
}

var errOutage = errors.New("synthetic db outage")

type errRow struct{}

func (errRow) Scan(...any) error { return errOutage }

func (f *flakyDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if f.down.Load() {
		return pgconn.CommandTag{}, errOutage
	}
	return f.inner.Exec(ctx, sql, args...)
}

func (f *flakyDB) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if f.down.Load() {
		return nil, errOutage
	}
	return f.inner.Query(ctx, sql, args...)
}

func (f *flakyDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if f.down.Load() {
		return errRow{}
	}
	return f.inner.QueryRow(ctx, sql, args...)
}

// memRuntime is a minimal in-memory Runtime (real runsc is exercised by the
// linux_isolation suite; this test is about the DB/journal protocol).
type memRuntime struct {
	mu    sync.Mutex
	alive map[string]bool
}

func (r *memRuntime) Start(_ context.Context, s sandbox.InstanceSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alive[s.Instance] = true
	return nil
}
func (r *memRuntime) Stop(_ context.Context, n string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.alive, n)
	return nil
}
func (r *memRuntime) Alive(_ context.Context, n string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.alive[n], nil
}
func (r *memRuntime) List(context.Context) ([]string, error) { return nil, nil }
func (r *memRuntime) Exec(context.Context, string, sandbox.Quota, sandbox.ExecRequest) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{}, nil
}

// TestPA08_A05_SupervisorTTLAndFenceWithRealDB: lease lifecycle mirrored
// to real PostgreSQL; during a DB outage no new lease is created, renewal
// is refused and the local TTL still stops the orphan; the mirror catches
// up afterwards; a DB halt kills the sandbox at the next heartbeat.
func TestPA08_A05_SupervisorTTLAndFenceWithRealDB(t *testing.T) {
	ctx := context.Background()
	d := newDB(t, 0)
	o := seedOwner(t, d)
	supc := d.conn("pa_supervisor")
	setSandboxFence(t, supc, false, 1)
	db := &flakyDB{inner: supc}
	var mu sync.Mutex
	now := time.Now().UTC()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(dd time.Duration) { mu.Lock(); now = now.Add(dd); mu.Unlock() }
	rt := &memRuntime{alive: map[string]bool{}}
	sup, err := sandbox.New(sandbox.Config{MaxTTL: time.Minute, MaxLifetime: 10 * time.Minute, ReapInterval: time.Hour, Clock: clock},
		sandbox.Deps{Journal: sandbox.NewJournal(filepath.Join(t.TempDir(), "journal.json")), Fence: sandbox.PGFenceReader{DB: db},
			Store: sandbox.PGStore{DB: db}, Runtime: rt, Scratch: sandbox.DirScratch{Root: t.TempDir(), UID: -1, GID: -1},
			Network: nil, Profiles: []sandbox.Profile{sbxProfiles()[0]}, InitJournal: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sup.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer sup.Close()
	req := sandbox.AcquireRequest{OwnerID: contracts.MustParseUUID(o.ID), ProfileID: sandbox.ProfileOfflineCode,
		RunID: contracts.MustParseUUID(o.Run), Quota: sandbox.DefaultQuota, TTL: time.Minute, Fence: contracts.Fence{HaltGeneration: 1}}
	l, err := sup.Acquire(ctx, req)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	dbState := func(id contracts.UUID) (string, int64) {
		var s string
		var g int64
		if err := d.admin().QueryRow(ctx, `SELECT state, generation FROM sandbox_leases WHERE id = $1`, id.String()).Scan(&s, &g); err != nil {
			t.Fatal(err)
		}
		return s, g
	}
	if s, g := dbState(l.ID); s != "active" || g != 2 {
		t.Fatalf("db after acquire = %s/%d", s, g)
	}
	advance(30 * time.Second)
	if l, err = sup.Renew(ctx, l.ID, l.Fence); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if s, g := dbState(l.ID); s != "active" || g != 3 {
		t.Fatalf("db after renew = %s/%d", s, g)
	}

	// DB outage: broker heartbeats are refused, new leases refused.
	db.down.Store(true)
	if _, err := sup.Acquire(ctx, req); contracts.CodeOf(err) != contracts.CodeUnavailable {
		t.Fatalf("acquire during outage = %v", err)
	}
	advance(30 * time.Second)
	if _, err := sup.Renew(ctx, l.ID, l.Fence); contracts.CodeOf(err) != contracts.CodeUnavailable {
		t.Fatalf("renew during outage = %v", err)
	}
	advance(31 * time.Second)
	sup.Reap(ctx)
	if alive, _ := rt.Alive(ctx, l.Instance); alive {
		t.Fatal("orphan survived TTL during DB outage")
	}
	if s, _ := dbState(l.ID); s != "active" {
		t.Fatalf("db changed during outage: %s", s)
	}
	db.down.Store(false)
	sup.Reap(ctx)
	if s, _ := dbState(l.ID); s != "expired" {
		t.Fatalf("db after recovery = %s, want expired", s)
	}

	// DB halt: next heartbeat kills the sandbox and the row becomes failed.
	l2, err := sup.Acquire(ctx, req)
	if err != nil {
		t.Fatalf("acquire after recovery: %v", err)
	}
	setSandboxFence(t, supc, true, 2)
	if _, err := sup.Renew(ctx, l2.ID, l2.Fence); contracts.CodeOf(err) != contracts.CodeHalted {
		t.Fatalf("renew after halt = %v", err)
	}
	if alive, _ := rt.Alive(ctx, l2.Instance); alive {
		t.Fatal("sandbox alive after halt")
	}
	if s, _ := dbState(l2.ID); s != "failed" {
		t.Fatalf("db after halt = %s", s)
	}
	setSandboxFence(t, supc, false, 3)
	if _, err := sup.Acquire(ctx, req); contracts.CodeOf(err) != contracts.CodeConflict {
		t.Fatalf("acquire with pre-halt fence = %v, want CONFLICT", err)
	}
	req.Fence = contracts.Fence{HaltGeneration: 3}
	if _, err := sup.Acquire(ctx, req); err != nil {
		t.Fatalf("acquire with current fence: %v", err)
	}
	var events []string
	rows, err := d.admin().Query(ctx, `SELECT type FROM sandbox_events WHERE lease_id = $1 ORDER BY generation`, l.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	events, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"provisioning", "active", "renewed", "expired"}; len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
}
