//go:build integration

// W0-02a Temporal harness: a real, production-shaped Temporal server (no
// embedded dev server) started on first use and shared by the W0-02 tests:
//
//   - its own PostgreSQL container (same pinned image as the app harness,
//     separate cluster from the application database);
//   - two databases with two distinct LOGIN roles and random passwords:
//     temporal (persistence, role temporal_persistence) and
//     temporal_visibility (visibility, role temporal_visibility); PUBLIC has
//     no CONNECT and each role may connect only to its own database;
//   - schemas created with the supported tool (temporal-sql-tool from the
//     pinned temporalio/admin-tools image: setup-schema -v 0.0, then
//     update-schema with the versioned postgresql/v12 directories);
//   - temporalio/server pinned by digest, DB=postgres12 with separate
//     persistence and visibility credentials, frontend published on a random
//     loopback port only;
//   - namespace registered through the SDK namespace client.
//
// Everything is synthetic and removed after the run. Set
// PA_TEST_TEMPORAL_IMAGE / PA_TEST_TEMPORAL_ADMIN_IMAGE to override images.
// There is deliberately no "use an existing server" shortcut: the tests
// must prove the supported schema setup on every run.
package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	tlog "go.temporal.io/sdk/log"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	defaultTemporalImage = "temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670"
	defaultAdminImage    = "temporalio/admin-tools:1.32.2@sha256:4a95866efba29d7e17ab012df5232795e8b0ad0f7d5f9d1ec4df321f7792a754"
	temporalNamespace    = "pa-it"
	persistenceRole      = "temporal_persistence"
	visibilityRole       = "temporal_visibility"
)

type temporalStack struct {
	network, pg, server string
	hostPort            string
	client              client.Client
	persistencePW       string
	visibilityPW        string
	// Evidence recorded at startup.
	ServerVersion      string
	PersistenceSchema  string
	VisibilitySchema   string
	ServerImage        string
	AdminImage         string
	ServerImageDigests string
}

var (
	temporalOnce  sync.Once
	temporalStk   *temporalStack
	temporalErr   error
	temporalClean []func()
)

// stopTemporal is called by TestMain after m.Run.
func stopTemporal() {
	if temporalStk != nil {
		temporalStk.client.Close()
		out, err := exec.Command("docker", "stats", "--no-stream", "--format",
			"{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}} net={{.NetIO}} block={{.BlockIO}} pids={{.PIDs}}",
			temporalStk.server, temporalStk.pg).CombinedOutput()
		fmt.Fprintf(os.Stderr, "temporal harness: resource usage at teardown (err=%v):\n%s\n", err, out)
		if sz, err := psqlValue(context.Background(), temporalStk.pg, "postgres",
			"SELECT string_agg(datname || '=' || pg_size_pretty(pg_database_size(datname)), ' ') FROM pg_database WHERE datname LIKE 'temporal%'"); err == nil {
			fmt.Fprintf(os.Stderr, "temporal harness: database sizes: %s\n", sz)
		}
	}
	for i := len(temporalClean) - 1; i >= 0; i-- {
		temporalClean[i]()
	}
}

// needTemporal returns the shared stack or fails the test (never skips).
func needTemporal(t *testing.T) *temporalStack {
	t.Helper()
	temporalOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		temporalStk, temporalErr = startTemporal(ctx)
	})
	if temporalErr != nil {
		t.Fatalf("temporal harness: %v", temporalErr)
	}
	return temporalStk
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func docker(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("docker %s: %w: %s", args[0], err, tail(string(out), 1500))
	}
	return string(out), nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func startTemporal(ctx context.Context) (*temporalStack, error) {
	s := &temporalStack{
		ServerImage: envOr("PA_TEST_TEMPORAL_IMAGE", defaultTemporalImage),
		AdminImage:  envOr("PA_TEST_TEMPORAL_ADMIN_IMAGE", defaultAdminImage),
	}
	pgImage := envOr("PA_TEST_PG_IMAGE", defaultImage)
	suffix := randHex(4)
	s.network, s.pg, s.server = "pa-it-tnet-"+suffix, "pa-it-tpg-"+suffix, "pa-it-tsrv-"+suffix
	s.persistencePW, s.visibilityPW = randHex(16), randHex(16)
	adminPW := randHex(16)

	if _, err := docker(ctx, "network", "create", s.network); err != nil {
		return nil, err
	}
	temporalClean = append(temporalClean, func() { _ = exec.Command("docker", "network", "rm", s.network).Run() })
	if _, err := docker(ctx, "run", "-d", "--rm", "--name", s.pg, "--network", s.network,
		"-e", "POSTGRES_PASSWORD="+adminPW, "-e", "POSTGRES_USER=postgres", pgImage); err != nil {
		return nil, err
	}
	temporalClean = append(temporalClean, func() { _ = exec.Command("docker", "rm", "-f", s.pg).Run() })
	if err := waitPGContainer(ctx, s.pg); err != nil {
		return nil, err
	}
	// Separate persistence/visibility roles and databases.
	setup := []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE", persistenceRole, s.persistencePW),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOCREATEDB NOCREATEROLE", visibilityRole, s.visibilityPW),
		"CREATE DATABASE temporal OWNER " + persistenceRole,
		"CREATE DATABASE temporal_visibility OWNER " + visibilityRole,
		"REVOKE ALL ON DATABASE temporal FROM PUBLIC",
		"REVOKE ALL ON DATABASE temporal_visibility FROM PUBLIC",
	}
	args := []string{"exec", s.pg, "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres"}
	for _, q := range setup {
		args = append(args, "-c", q)
	}
	if _, err := docker(ctx, args...); err != nil {
		return nil, errors.New("temporal role/database setup failed")
	}
	// Supported schema tooling, run as each database's own role.
	for _, sc := range []struct{ user, pw, db, dir string }{
		{persistenceRole, s.persistencePW, "temporal", "/etc/temporal/schema/postgresql/v12/temporal/versioned"},
		{visibilityRole, s.visibilityPW, "temporal_visibility", "/etc/temporal/schema/postgresql/v12/visibility/versioned"},
	} {
		base := []string{"run", "--rm", "--network", s.network, "--entrypoint", "temporal-sql-tool", s.AdminImage,
			"--plugin", "postgres12", "--ep", s.pg, "-p", "5432", "-u", sc.user, "--pw", sc.pw, "--db", sc.db}
		if _, err := docker(ctx, append(base, "setup-schema", "-v", "0.0")...); err != nil {
			return nil, fmt.Errorf("setup-schema %s failed", sc.db)
		}
		if _, err := docker(ctx, append(base, "update-schema", "-d", sc.dir)...); err != nil {
			return nil, fmt.Errorf("update-schema %s failed", sc.db)
		}
	}
	var err error
	if s.PersistenceSchema, err = psqlValue(ctx, s.pg, "temporal", "SELECT curr_version FROM schema_version"); err != nil {
		return nil, err
	}
	if s.VisibilitySchema, err = psqlValue(ctx, s.pg, "temporal_visibility", "SELECT curr_version FROM schema_version"); err != nil {
		return nil, err
	}

	// Server: created, dynamic config copied in, then started.
	if _, err := docker(ctx, "create", "--name", s.server, "--network", s.network, "-p", "127.0.0.1::7233",
		"-e", "DB=postgres12", "-e", "DB_PORT=5432", "-e", "POSTGRES_SEEDS="+s.pg,
		"-e", "POSTGRES_USER="+persistenceRole, "-e", "POSTGRES_PWD="+s.persistencePW,
		"-e", "DBNAME=temporal", "-e", "VISIBILITY_DBNAME=temporal_visibility",
		"-e", "VISIBILITY_POSTGRES_USER="+visibilityRole, "-e", "VISIBILITY_POSTGRES_PWD="+s.visibilityPW,
		"-e", "BIND_ON_IP=0.0.0.0", "-e", "DYNAMIC_CONFIG_FILE_PATH=/tmp/pa-dynamicconfig.yaml",
		s.ServerImage); err != nil {
		return nil, err
	}
	temporalClean = append(temporalClean, func() { _ = exec.Command("docker", "rm", "-f", s.server).Run() })
	if _, err := docker(ctx, "cp", "../temporal/dynamicconfig.yaml", s.server+":/tmp/pa-dynamicconfig.yaml"); err != nil {
		return nil, err
	}
	if _, err := docker(ctx, "start", s.server); err != nil {
		return nil, err
	}
	out, err := docker(ctx, "port", s.server, "7233/tcp")
	if err != nil {
		return nil, err
	}
	s.hostPort = strings.TrimSpace(strings.Split(strings.TrimSpace(out), "\n")[0])
	if d, err := docker(ctx, "image", "inspect", "--format", "{{json .RepoDigests}}", s.ServerImage); err == nil {
		s.ServerImageDigests = strings.TrimSpace(d)
	}

	c, err := dialTemporal(ctx, s.hostPort, "temporal-system")
	if err != nil {
		return nil, s.withLogs(ctx, err)
	}
	info, err := c.WorkflowService().GetSystemInfo(ctx, &workflowservice.GetSystemInfoRequest{})
	if err != nil {
		c.Close()
		return nil, s.withLogs(ctx, err)
	}
	s.ServerVersion = info.GetServerVersion()
	c.Close()
	if err := registerNamespace(ctx, s.hostPort); err != nil {
		return nil, s.withLogs(ctx, err)
	}
	if s.client, err = dialTemporal(ctx, s.hostPort, temporalNamespace); err != nil {
		return nil, s.withLogs(ctx, err)
	}
	if err := waitNamespaceUsable(ctx, s.client); err != nil {
		return nil, s.withLogs(ctx, err)
	}
	fmt.Fprintf(os.Stderr, "temporal harness: server %s image %s digests %s; admin-tools %s; persistence schema %s (role %s), visibility schema %s (role %s); frontend %s; namespace %s\n",
		s.ServerVersion, s.ServerImage, s.ServerImageDigests, s.AdminImage, s.PersistenceSchema, persistenceRole,
		s.VisibilitySchema, visibilityRole, s.hostPort, temporalNamespace)
	return s, nil
}

func (s *temporalStack) withLogs(ctx context.Context, err error) error {
	logs, _ := exec.CommandContext(ctx, "docker", "logs", "--tail", "40", s.server).CombinedOutput()
	return fmt.Errorf("%w\nserver log tail:\n%s", err, tail(string(logs), 4000))
}

func waitPGContainer(ctx context.Context, name string) error {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		// Two consecutive successes: the image restarts postgres once after init.
		if _, err := psqlValue(ctx, name, "postgres", "SELECT 1"); err == nil {
			time.Sleep(time.Second)
			if _, err := psqlValue(ctx, name, "postgres", "SELECT 1"); err == nil {
				return nil
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("temporal postgres not ready")
}

func psqlValue(ctx context.Context, container, db, q string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", container, "psql", "-U", "postgres", "-d", db,
		"-tA", "-v", "ON_ERROR_STOP=1", "-c", q).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("psql %s: %w", db, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// psqlAs runs q as role in db inside the container (local socket).
func psqlAs(ctx context.Context, container, role, db, q string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "exec", container, "psql", "-U", role, "-d", db,
		"-tA", "-v", "ON_ERROR_STOP=1", "-c", q).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func quietTemporalLogger() tlog.Logger {
	return tlog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func dialTemporal(ctx context.Context, hostPort, ns string) (client.Client, error) {
	deadline := time.Now().Add(2 * time.Minute)
	var last error
	for time.Now().Before(deadline) {
		c, err := client.Dial(client.Options{HostPort: hostPort, Namespace: ns, Identity: "pa-it-client",
			Logger: quietTemporalLogger()})
		if err == nil {
			hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_, err = c.CheckHealth(hctx, &client.CheckHealthRequest{})
			cancel()
			if err == nil {
				return c, nil
			}
			c.Close()
		}
		last = err
		time.Sleep(time.Second)
	}
	return nil, fmt.Errorf("temporal frontend not healthy: %w", last)
}

func registerNamespace(ctx context.Context, hostPort string) error {
	nc, err := client.NewNamespaceClient(client.Options{HostPort: hostPort, Identity: "pa-it-client", Logger: quietTemporalLogger()})
	if err != nil {
		return err
	}
	defer nc.Close()
	deadline := time.Now().Add(time.Minute)
	for {
		err = nc.Register(ctx, &workflowservice.RegisterNamespaceRequest{
			Namespace: temporalNamespace, WorkflowExecutionRetentionPeriod: durationpb.New(24 * time.Hour),
		})
		if err == nil || strings.Contains(err.Error(), "already exists") {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("register namespace: %w", err)
		}
		time.Sleep(time.Second)
	}
}

// waitNamespaceUsable retries a probe start until the frontend namespace
// cache knows the namespace, then terminates the probe.
func waitNamespaceUsable(ctx context.Context, c client.Client) error {
	deadline := time.Now().Add(90 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		id := "probe-" + randHex(6)
		_, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: id, TaskQueue: "pa-it-probe"}, "Probe")
		if err == nil {
			return c.TerminateWorkflow(ctx, id, "", "harness probe")
		}
		last = err
		time.Sleep(time.Second)
	}
	return fmt.Errorf("namespace not usable: %w", last)
}
