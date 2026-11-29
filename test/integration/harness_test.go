//go:build integration

// Package integration runs W0-01c database tests against a real PostgreSQL.
//
// The harness uses PA_TEST_DATABASE_URL (a SUPERUSER DSN of a disposable
// cluster) when set; otherwise it starts a throwaway container from
// PA_TEST_PG_IMAGE (default pinned pgvector/pgvector:0.8.7-pg18-trixie by
// digest) with `docker run` on a random loopback port and removes it after
// the run. Each test gets a fresh database, bootstrapped with
// migrations/bootstrap/roles.sql. Synthetic data only.
package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

const defaultImage = "pgvector/pgvector:0.8.7-pg18-trixie@sha256:ab49524d18df7200b74ac9a475e1db6297fc1eb57da4c214c63d10ecc4b754fa"

// Group roles and the LOGIN test members created by the harness.
var groupRoles = []string{"pa_migrator", "pa_api", "pa_worker", "pa_broker", "pa_supervisor", "pa_backup"}

var (
	adminURL      *url.URL // superuser DSN of the cluster (database "postgres")
	loginPassword string   // random, per run, never persisted
	bootstrapMu   sync.Mutex
)

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration harness:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	ctx := context.Background()
	loginPassword = randHex(16)
	if dsn := os.Getenv("PA_TEST_DATABASE_URL"); dsn != "" {
		u, err := url.Parse(dsn)
		if err != nil {
			return 0, fmt.Errorf("PA_TEST_DATABASE_URL: %w", err)
		}
		adminURL = u
	} else {
		stop, u, err := startContainer(ctx)
		if stop != nil {
			defer stop()
		}
		if err != nil {
			return 0, err
		}
		adminURL = u
	}
	if err := waitReady(ctx, adminURL.String()); err != nil {
		return 0, err
	}
	if err := createLoginRoles(ctx); err != nil {
		return 0, err
	}
	// W0-02: the Temporal stack is started lazily by needTemporal.
	defer stopTemporal()
	return m.Run(), nil
}

func startContainer(ctx context.Context) (func(), *url.URL, error) {
	image := os.Getenv("PA_TEST_PG_IMAGE")
	if image == "" {
		image = defaultImage
	}
	pw := randHex(16)
	name := "pa-it-" + randHex(4)
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+pw, "-e", "POSTGRES_USER=postgres",
		"-p", "127.0.0.1::5432", image).CombinedOutput()
	if err != nil {
		return nil, nil, fmt.Errorf("docker run %s: %v: %s", image, err, out)
	}
	stop := func() { _ = exec.Command("docker", "rm", "-f", name).Run() }
	portOut, err := exec.CommandContext(ctx, "docker", "port", name, "5432/tcp").CombinedOutput()
	if err != nil {
		return stop, nil, fmt.Errorf("docker port: %v: %s", err, portOut)
	}
	hostPort := strings.TrimSpace(strings.Split(strings.TrimSpace(string(portOut)), "\n")[0])
	u := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", pw), Host: hostPort, Path: "/postgres",
		RawQuery: "sslmode=disable"}
	fmt.Fprintf(os.Stderr, "integration harness: container %s image %s at %s\n", name, image, hostPort)
	return stop, u, nil
}

func waitReady(ctx context.Context, dsn string) error {
	deadline := time.Now().Add(90 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		c, err := pgx.Connect(ctx, dsn)
		if err == nil {
			var super bool
			err = c.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super)
			_ = c.Close(ctx)
			if err == nil {
				if !super {
					return errors.New("admin DSN must be a superuser of a disposable cluster")
				}
				return nil
			}
		}
		last = err
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("postgres not ready: %w", last)
}

// createLoginRoles creates the group roles (via bootstrap on the admin DB)
// and one LOGIN member per group role: t_<group>.
func createLoginRoles(ctx context.Context) error {
	if err := store.Bootstrap(ctx, adminURL.String()); err != nil {
		return err
	}
	c, err := pgx.Connect(ctx, adminURL.String())
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	for _, g := range groupRoles {
		login := "t_" + g
		if _, err := c.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, login)); err != nil {
			return err
		}
		if _, err := c.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN INHERIT PASSWORD '%s' IN ROLE %s`, login, loginPassword, g)); err != nil {
			return err
		}
	}
	return nil
}

// testDB is a fresh, bootstrapped database.
type testDB struct {
	t    *testing.T
	name string
}

// newDB creates and bootstraps a database. migrateTo: 0 = latest, -1 = none,
// n = up to version n.
func newDB(t *testing.T, migrateTo int64) *testDB {
	t.Helper()
	ctx := context.Background()
	name := "t_" + strings.ToLower(randHex(6))
	admin := mustConnect(t, adminURL.String())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	_ = admin.Close(ctx)
	db := &testDB{t: t, name: name}
	t.Cleanup(func() {
		c, err := pgx.Connect(ctx, adminURL.String())
		if err == nil {
			_, _ = c.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			_ = c.Close(ctx)
		}
	})
	bootstrapMu.Lock()
	err := store.Bootstrap(ctx, db.adminDSN())
	bootstrapMu.Unlock()
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	switch {
	case migrateTo == 0:
		if err := store.Migrate(ctx, db.dsn("pa_migrator")); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	case migrateTo > 0:
		if err := store.MigrateTo(ctx, db.dsn("pa_migrator"), migrateTo); err != nil {
			t.Fatalf("migrate to %d: %v", migrateTo, err)
		}
	}
	return db
}

func (d *testDB) adminDSN() string {
	u := *adminURL
	u.Path = "/" + d.name
	return u.String()
}

// dsn returns the DSN of the LOGIN member of group role g.
func (d *testDB) dsn(g string) string {
	u := *adminURL
	u.User = url.UserPassword("t_"+g, loginPassword)
	u.Path = "/" + d.name
	return u.String()
}

func (d *testDB) admin() *pgx.Conn { return d.conn("") }

// conn connects as the login member of group g ("" = superuser admin).
func (d *testDB) conn(g string) *pgx.Conn {
	d.t.Helper()
	dsn := d.adminDSN()
	if g != "" {
		dsn = d.dsn(g)
	}
	c := mustConnect(d.t, dsn)
	d.t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func mustConnect(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = store.Schema
	c, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return c
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func id() string { return contracts.NewV7().String() }

func digest(s string) []byte {
	d := contracts.SHA256([]byte(s))
	return d[:]
}

// sqlstate returns the PostgreSQL SQLSTATE of err, or "".
func sqlstate(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// execAs runs one statement and returns its error.
func execAs(c *pgx.Conn, sql string, args ...any) error {
	_, err := c.Exec(context.Background(), sql, args...)
	return err
}

// wantState asserts err carries SQLSTATE code.
func wantState(t *testing.T, err error, code, what string) {
	t.Helper()
	if got := sqlstate(err); got != code {
		t.Errorf("%s: SQLSTATE = %q (err %v), want %s", what, got, err, code)
	}
}

func mustExec(t *testing.T, c *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if err := execAs(c, sql, args...); err != nil {
		t.Fatalf("exec %q: %v", firstLine(sql), err)
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

const labelsJSON = `{"integrity":"owner_confirmed","confidentiality":"personal","residency":"hosted_allowed","source_ids":[],"tainted":false}`

// owner is a synthetic owner fixture with one of each base row.
type owner struct {
	ID, Session, Bot, BotRev, Artifact, Policy, Run, Step, Item string
	BlobDigest                                                  []byte
	PolicyVersion                                               int64
}

// seedUser inserts a synthetic user as pa_api.
func seedUser(t *testing.T, api *pgx.Conn) string {
	t.Helper()
	u := id()
	mustExec(t, api, `INSERT INTO users (id, owner_id, display_name, timezone, state, revision)
		VALUES ($1, $1, 'Synthetic Owner', 'UTC', 'active', 1)`, u)
	return u
}

// seedOwner inserts a complete synthetic owner graph using the runtime roles
// that are expected to own each write (proving the grants suffice).
func seedOwner(t *testing.T, d *testDB) owner {
	t.Helper()
	ctx := context.Background()
	api, worker := d.conn("pa_api"), d.conn("pa_worker")
	o := owner{ID: seedUser(t, api), PolicyVersion: 1}
	o.BlobDigest = digest("blob-" + o.ID)
	mustExec(t, api, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state, verified_at)
		VALUES ($1, 10, $2, 'ready', now())`, o.BlobDigest, "sha256/"+hex.EncodeToString(o.BlobDigest))
	o.Artifact = id()
	mustExec(t, api, `INSERT INTO artifacts (id, owner_id, blob_digest, media_type, display_name, labels, access_scope, state, revision)
		VALUES ($1, $2, $3, 'text/plain', 'synthetic.txt', $4, '{}', 'active', 1)`, o.Artifact, o.ID, o.BlobDigest, labelsJSON)
	o.Policy = id()
	mustExec(t, api, `INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state, activated_at)
		VALUES ($1, $2, 1, $3, $4, 'active', now())`, o.Policy, o.ID, digest("policy-"+o.ID), o.Artifact)

	o.Bot, o.BotRev = id(), id()
	tx, err := api.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bots (id, owner_id, name, active_revision, is_primary, state, revision)
		VALUES ($1, $2, 'primary', 1, true, 'active', 1)`, o.Bot, o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bot_revisions (id, owner_id, bot_id, revision, persona_ref, data_scope)
		VALUES ($1, $2, $3, 1, $4, '{}')`, o.BotRev, o.ID, o.Bot, o.Artifact); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit bot+revision (deferred FK): %v", err)
	}
	o.Session = id()
	mustExec(t, api, `INSERT INTO sessions (id, owner_id, bot_id, title, state, revision)
		VALUES ($1, $2, $3, 'synthetic', 'active', 1)`, o.Session, o.ID, o.Bot)
	o.Run = id()
	mustExec(t, api, insertRunSQL, o.Run, o.ID, o.Session, o.Bot, o.Run, "wf-"+o.Run, labelsJSON, int64(1))
	o.Step = id()
	mustExec(t, worker, `INSERT INTO run_steps (id, owner_id, run_id, step_no, status, attempt_generation)
		VALUES ($1, $2, $3, 1, 'running', 1)`, o.Step, o.ID, o.Run)
	o.Item = id()
	mustExec(t, worker, insertItemSQL, o.Item, o.ID, o.Run, o.Artifact, o.BlobDigest)
	return o
}

// insertRunSQL args: id, owner, session, bot, root, workflow id, labels, policy revision.
const insertRunSQL = `INSERT INTO runs (id, owner_id, session_id, bot_id, root_run_id, mode, start_mode, workflow_type,
	origin, temporal_workflow_id, status, revision, labels, deadline, max_steps, policy_revision, fence_epoch, halt_generation)
	VALUES ($1, $2, $3, $4, $5, 'workflow', 'root', 'agent', 'chat', $6, 'queued', 1, $7, now() + interval '1 hour', 10, $8, 0, 0)`

// insertItemSQL args: id, owner, run, artifact, digest.
const insertItemSQL = `INSERT INTO context_items (id, owner_id, run_id, kind, artifact_id, digest, integrity, confidentiality,
	residency, tainted, authority, source_revision, label_version)
	VALUES ($1, $2, $3, 'owner_message', $4, $5, 'owner_confirmed', 'personal', 'hosted_allowed', false, 'owner_instruction', 1, 1)`
