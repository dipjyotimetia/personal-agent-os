//go:build linux_isolation

// Package isolation runs the W0-04 real-Linux isolation tests: real gVisor
// runsc sandboxes, real network namespaces and nftables rules, real cgroup
// limits and a real PostgreSQL lease store.
//
// It runs ONLY inside the privileged nested dev container started by
// scripts/isolation/run.sh (make test-isolation): Docker Desktop's linuxkit
// VM on the developer host. That is "nested dev-VM evidence", NOT PA-23
// target-host evidence. Synthetic data only; no external network is used
// (all "public" targets are local dummy-interface addresses).
//
// Required environment (set by run.sh):
//
//	PA_ISO_RUNSC         absolute path of the verified runsc binary
//	PA_ISO_BIN           directory with pa-supervisor and sbxprobe
//	PA_ISO_DB_ADMIN_URL  superuser DSN of a disposable PostgreSQL
package isolation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox/egress"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

const (
	isoRoot     = "/var/lib/pa-iso"
	templateDir = isoRoot + "/templates/base/rootfs"
	publicIP    = "11.0.0.1"  // synthetic "public" address on a local dummy interface
	privateIP   = "10.99.0.1" // synthetic private service on the same dummy interface
	anyPort     = "9099"      // listener on 0.0.0.0 (lateral-movement target)
)

var (
	runscBin, binDir string
	tmplDigest       contracts.Digest
	adminURL         *url.URL
	supURL           string // DSN of the LOGIN member of pa_supervisor
	ownerID, runID   contracts.UUID
	pgHostPort       string
	measurements     = map[string]string{}
	measureMu        sync.Mutex
)

func measure(t *testing.T, key string, v any) {
	t.Helper()
	measureMu.Lock()
	measurements[key] = fmt.Sprint(v)
	measureMu.Unlock()
	t.Logf("MEASURE %s=%v", key, v)
}

func TestMain(m *testing.M) {
	code, err := setup(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolation harness:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func setup(m *testing.M) (int, error) {
	if os.Geteuid() != 0 {
		return 0, fmt.Errorf("must run as root inside the privileged dev container (make test-isolation)")
	}
	runscBin, binDir = os.Getenv("PA_ISO_RUNSC"), os.Getenv("PA_ISO_BIN")
	if runscBin == "" || binDir == "" || os.Getenv("PA_ISO_DB_ADMIN_URL") == "" {
		return 0, fmt.Errorf("PA_ISO_RUNSC, PA_ISO_BIN and PA_ISO_DB_ADMIN_URL are required")
	}
	if err := delegateCgroups(); err != nil {
		return 0, fmt.Errorf("cgroup delegation: %w", err)
	}
	start := time.Now()
	if err := buildTemplate(); err != nil {
		return 0, fmt.Errorf("template: %w", err)
	}
	d, err := sandbox.TreeDigest(templateDir)
	if err != nil {
		return 0, err
	}
	tmplDigest = contracts.Digest(d)
	fmt.Fprintf(os.Stderr, "MEASURE template_build_and_digest_ms=%d template_digest=%s\n", time.Since(start).Milliseconds(), tmplDigest)
	if err := targets(); err != nil {
		return 0, fmt.Errorf("targets: %w", err)
	}
	if err := database(); err != nil {
		return 0, fmt.Errorf("database: %w", err)
	}
	code := m.Run()
	printMeasurements()
	return code, nil
}

func printMeasurements() {
	measureMu.Lock()
	defer measureMu.Unlock()
	keys := make([]string, 0, len(measurements))
	for k := range measurements {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(os.Stderr, "MEASURE-SUMMARY %s=%s\n", k, measurements[k])
	}
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustRun(name string, args ...string) error {
	if out, err := run(name, args...); err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, out)
	}
	return nil
}

// delegateCgroups moves every process of this container into a leaf cgroup
// so the root cgroup can enable controllers for runsc sandboxes.
func delegateCgroups() error {
	if err := os.MkdirAll("/sys/fs/cgroup/init", 0o755); err != nil {
		return err
	}
	procs, err := os.ReadFile("/sys/fs/cgroup/cgroup.procs")
	if err != nil {
		return err
	}
	for _, p := range strings.Fields(string(procs)) {
		_ = os.WriteFile("/sys/fs/cgroup/init/cgroup.procs", []byte(p), 0o644)
	}
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		return err
	}
	var en []string
	for _, c := range strings.Fields(string(ctrl)) {
		en = append(en, "+"+c)
	}
	return os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte(strings.Join(en, " ")), 0o644)
}

// buildTemplate creates the synthetic test template from this container's
// own Debian userspace plus sbxprobe, with no setuid/setgid files, no DNS
// configuration and root-owned read-only permissions.
func buildTemplate() error {
	_ = os.RemoveAll(filepath.Dir(templateDir))
	if err := os.MkdirAll(templateDir, 0o755); err != nil {
		return err
	}
	for _, d := range []string{"/bin", "/lib", "/usr", "/etc", "/sbin"} {
		if _, err := os.Lstat(d); err == nil {
			if err := mustRun("cp", "-a", d, templateDir+"/"); err != nil {
				return err
			}
		}
	}
	if err := mustRun("cp", filepath.Join(binDir, "sbxprobe"), templateDir+"/usr/local/bin/sbxprobe"); err != nil {
		return err
	}
	for _, d := range []string{"proc", "tmp", "dev", "sys", "work"} {
		if err := os.MkdirAll(filepath.Join(templateDir, d), 0o755); err != nil {
			return err
		}
	}
	// World-writable directory in the template: writes must still fail
	// because the root filesystem is mounted read-only (not just by mode).
	if err := os.Mkdir(filepath.Join(templateDir, "rwprobe"), 0o777); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(templateDir, "rwprobe"), 0o1777|os.ModeSticky); err != nil {
		return err
	}
	for _, f := range []string{"etc/resolv.conf", "etc/hostname", "etc/shadow", "etc/gshadow"} {
		_ = os.Remove(filepath.Join(templateDir, f))
	}
	if err := os.WriteFile(filepath.Join(templateDir, "etc/hosts"), []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		return err
	}
	if err := mustRun("find", templateDir, "-xdev", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-type", "f",
		"-exec", "chmod", "ug-s", "{}", "+"); err != nil {
		return err
	}
	return mustRun("chown", "-R", "root:root", filepath.Dir(templateDir))
}

func targets() error {
	_, _ = run("ip", "link", "del", "padummy")
	for _, s := range [][]string{
		{"ip", "link", "add", "padummy", "type", "dummy"},
		{"ip", "addr", "add", publicIP + "/32", "dev", "padummy"},
		{"ip", "addr", "add", privateIP + "/32", "dev", "padummy"},
		{"ip", "link", "set", "padummy", "up"},
	} {
		if err := mustRun(s[0], s[1:]...); err != nil {
			return err
		}
	}
	serve := func(addr, body string) error {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return err
		}
		go func() {
			_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
		}()
		return nil
	}
	for addr, body := range map[string]string{
		publicIP + ":80": "public-content", privateIP + ":8080": "private-content", privateIP + ":80": "private-content",
		"127.0.0.1:8081": "loopback-content", "0.0.0.0:" + anyPort: "lateral-content",
	} {
		if err := serve(addr, body); err != nil {
			return err
		}
	}
	for _, addr := range []string{publicIP + ":53", "0.0.0.0:5353"} {
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return err
		}
		go func() {
			b := make([]byte, 512)
			for {
				n, a, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(b[:n], a)
			}
		}()
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func database() error {
	ctx := context.Background()
	u, err := url.Parse(os.Getenv("PA_ISO_DB_ADMIN_URL"))
	if err != nil {
		return err
	}
	// Pin the DB host to its IP so firewall rules and probes target it exactly.
	if ips, err := net.LookupHost(u.Hostname()); err == nil && len(ips) > 0 {
		u.Host = net.JoinHostPort(ips[0], u.Port())
	}
	adminURL = u
	pgHostPort = u.Host
	var c *pgx.Conn
	for i := 0; i < 200; i++ {
		if c, err = pgx.Connect(ctx, u.String()); err == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	if err := store.Bootstrap(ctx, u.String()); err != nil {
		return err
	}
	pw := randHex(16)
	for _, g := range []string{"pa_migrator", "pa_supervisor"} {
		if _, err := c.Exec(ctx, "DROP ROLE IF EXISTS t_"+g); err != nil {
			return err
		}
		if _, err := c.Exec(ctx, fmt.Sprintf("CREATE ROLE t_%s LOGIN INHERIT PASSWORD '%s' IN ROLE %s", g, pw, g)); err != nil {
			return err
		}
	}
	mk := func(role string) string {
		v := *u
		v.User = url.UserPassword("t_"+role, pw)
		return v.String()
	}
	if err := store.Migrate(ctx, mk("pa_migrator")); err != nil {
		return err
	}
	supURL = mk("pa_supervisor")
	return seed(ctx, c)
}

// seed inserts one synthetic owner with a run (as the superuser).
func seed(ctx context.Context, c *pgx.Conn) error {
	ownerID, runID = contracts.NewV7(), contracts.NewV7()
	o := ownerID.String()
	art, pol, bot, rev, sess := contracts.NewV7().String(), contracts.NewV7().String(), contracts.NewV7().String(),
		contracts.NewV7().String(), contracts.NewV7().String()
	dg := contracts.SHA256([]byte("iso-blob-" + o))
	pd := contracts.SHA256([]byte("iso-policy-" + o))
	labels := `{"integrity":"owner_confirmed","confidentiality":"personal","residency":"hosted_allowed","source_ids":[],"tainted":false}`
	tx, err := c.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	stmts := []struct {
		sql  string
		args []any
	}{
		{`SET search_path = pa`, nil},
		{`INSERT INTO users (id, owner_id, display_name, timezone, state, revision) VALUES ($1, $1, 'Synthetic Owner', 'UTC', 'active', 1)`, []any{o}},
		{`INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state, verified_at) VALUES ($1, 10, $2, 'ready', now())`, []any{dg[:], "sha256/" + dg.String()}},
		{`INSERT INTO artifacts (id, owner_id, blob_digest, media_type, display_name, labels, access_scope, state, revision)
			VALUES ($1, $2, $3, 'text/plain', 'synthetic.txt', $4, '{}', 'active', 1)`, []any{art, o, dg[:], labels}},
		{`INSERT INTO policy_revisions (id, owner_id, version, digest, policy_ref, state, activated_at) VALUES ($1, $2, 1, $3, $4, 'active', now())`,
			[]any{pol, o, pd[:], art}},
		{`INSERT INTO bots (id, owner_id, name, active_revision, is_primary, state, revision) VALUES ($1, $2, 'primary', 1, true, 'active', 1)`, []any{bot, o}},
		{`INSERT INTO bot_revisions (id, owner_id, bot_id, revision, persona_ref, data_scope) VALUES ($1, $2, $3, 1, $4, '{}')`, []any{rev, o, bot, art}},
		{`INSERT INTO sessions (id, owner_id, bot_id, title, state, revision) VALUES ($1, $2, $3, 'synthetic', 'active', 1)`, []any{sess, o, bot}},
		{`INSERT INTO runs (id, owner_id, session_id, bot_id, root_run_id, mode, start_mode, workflow_type, origin, temporal_workflow_id,
			status, revision, labels, deadline, max_steps, policy_revision, fence_epoch, halt_generation)
			VALUES ($1, $2, $3, $4, $1, 'workflow', 'root', 'agent', 'chat', $5, 'queued', 1, $6, now() + interval '1 hour', 10, 1, 0, 0)`,
			[]any{runID.String(), o, sess, bot, "wf-" + runID.String(), labels}},
	}
	for _, s := range stmts {
		if _, err := tx.Exec(ctx, s.sql, s.args...); err != nil {
			return fmt.Errorf("seed %q: %w", strings.Fields(s.sql)[0]+" "+strings.Fields(s.sql)[2], err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return setFence(ctx, false, 1)
}

// setFence sets system_state (superuser; simulates PA-20 halt/resume).
func setFence(ctx context.Context, halted bool, gen int64) error {
	c, err := pgx.Connect(ctx, adminURL.String())
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	_, err = c.Exec(ctx, `UPDATE pa.system_state SET halted = $1, mutation_enabled = NOT $1, halt_generation = $2,
		revision = revision + 1, reason_code = 'synthetic_iso', updated_at = now()`, halted, gen)
	return err
}

func currentFence(t *testing.T) contracts.Fence {
	t.Helper()
	c, err := pgx.Connect(context.Background(), adminURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	var f contracts.Fence
	if err := c.QueryRow(context.Background(), `SELECT restore_epoch, halt_generation FROM pa.system_state`).Scan(&f.RestoreEpoch, &f.HaltGeneration); err != nil {
		t.Fatal(err)
	}
	return f
}

func dbLeaseState(t *testing.T, id contracts.UUID) string {
	t.Helper()
	c, err := pgx.Connect(context.Background(), adminURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(context.Background()) }()
	var s string
	if err := c.QueryRow(context.Background(), `SELECT state FROM pa.sandbox_leases WHERE id = $1`, id.String()).Scan(&s); err != nil {
		return "missing"
	}
	return s
}

// env is an in-process supervisor wired to real runsc, tmpfs scratch,
// netns/nftables and PostgreSQL.
type env struct {
	t       *testing.T
	sup     *sandbox.Supervisor
	rt      *sandbox.RunscRuntime
	nm      *sandbox.NetnsManager
	pool    *pgxpool.Pool
	stopsMu sync.Mutex
	stops   map[string]func() // proxy listener addr -> stop
}

type envOpts struct {
	ttl, reap time.Duration
}

func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	if o.ttl == 0 {
		o.ttl = sandbox.DefaultTTL
	}
	if o.reap == 0 {
		o.reap = 250 * time.Millisecond
	}
	ctx := context.Background()
	dir := filepath.Join(isoRoot, "run-"+randHex(4))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rt, err := sandbox.NewRunsc(sandbox.RunscConfig{Binary: runscBin, StateRoot: dir + "/runsc", BundleRoot: dir + "/bundles",
		Platform: "systrap", Templates: map[string]sandbox.TemplatePin{"base": {RootFS: templateDir, Digest: tmplDigest}}})
	if err != nil {
		t.Fatalf("NewRunsc: %v", err)
	}
	px, err := egress.New(egress.Config{Resolver: staticResolver(), AllowedPorts: map[uint16]bool{80: true, 443: true},
		Log: func(d egress.Decision) {
			t.Logf("egress %s %s pinned=%s -> %s %d", d.Method, d.Host, d.Pinned, d.Reason, d.Status)
		}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, rt: rt, stops: map[string]func(){}}
	e.nm, err = sandbox.NewNetns(ctx, sandbox.NetnsConfig{IPBin: "/usr/sbin/ip", NftBin: "/usr/sbin/nft", SysctlBin: "/usr/sbin/sysctl",
		Proxy: px, Serve: func(ln net.Listener, h http.Handler) func() {
			srv := &http.Server{Handler: h}
			go func() { _ = srv.Serve(ln) }()
			stop := func() { _ = srv.Close() }
			e.stopsMu.Lock()
			e.stops[ln.Addr().String()] = stop
			e.stopsMu.Unlock()
			return stop
		}})
	if err != nil {
		t.Fatalf("NewNetns: %v", err)
	}
	e.pool, err = store.OpenPool(ctx, supURL)
	if err != nil {
		t.Fatal(err)
	}
	e.sup, err = sandbox.New(sandbox.Config{MaxTTL: o.ttl, MaxLifetime: 30 * time.Minute, ReapInterval: o.reap, MaxActive: 6},
		sandbox.Deps{Journal: sandbox.NewJournal(dir + "/journal.json"), Fence: sandbox.PGFenceReader{DB: e.pool},
			Store: sandbox.PGStore{DB: e.pool}, Runtime: rt,
			Scratch: sandbox.TmpfsScratch{DirScratch: sandbox.DirScratch{Root: dir + "/scratch", UID: sandbox.SandboxUID, GID: sandbox.SandboxGID}},
			Network: e.nm, Profiles: sandbox.FixedProfiles(map[string]contracts.Digest{"base": tmplDigest}), InitJournal: true,
			Log: func(ev, id, reason string) { t.Logf("lease %s %s (%s)", id, ev, reason) }})
	if err != nil {
		t.Fatalf("supervisor: %v", err)
	}
	if err := e.sup.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = e.sup.Halt(context.Background(), currentFence(t))
		e.sup.Close()
		e.pool.Close()
		names, _ := rt.List(context.Background())
		if len(names) != 0 {
			t.Errorf("instances left after cleanup: %v", names)
		}
		_ = os.RemoveAll(dir)
	})
	return e
}

type staticRes map[string][]netip.Addr

func (s staticRes) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := s[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func staticResolver() staticRes {
	return staticRes{
		"public.test":  {netip.MustParseAddr(publicIP)},
		"private.test": {netip.MustParseAddr(privateIP)},
		"meta.test":    {netip.MustParseAddr("169.254.169.254")},
		"mixed.test":   {netip.MustParseAddr(publicIP), netip.MustParseAddr(privateIP)},
		"mapped.test":  {netip.MustParseAddr("::ffff:" + privateIP)},
	}
}

func (e *env) acquire(profile string, q sandbox.Quota, ttl time.Duration) sandbox.SandboxLease {
	e.t.Helper()
	if ttl == 0 {
		ttl = time.Minute
	}
	l, err := e.sup.Acquire(context.Background(), sandbox.AcquireRequest{OwnerID: ownerID, ProfileID: profile, RunID: runID,
		Quota: q, TTL: ttl, Fence: currentFence(e.t)})
	if err != nil {
		e.t.Fatalf("acquire %s: %v", profile, err)
	}
	return l
}

func (e *env) exec(l sandbox.SandboxLease, timeout time.Duration, argv ...string) sandbox.ExecResult {
	e.t.Helper()
	res, err := e.sup.ExecAndEnforce(context.Background(), l.ID, l.Fence, sandbox.ExecRequest{Argv: argv, Timeout: timeout})
	if err != nil {
		e.t.Fatalf("exec %v: %v", argv, err)
	}
	return res
}

func out(r sandbox.ExecResult) string {
	return strings.TrimSpace(string(r.Stdout) + string(r.Stderr))
}

// cgroupFile reads a cgroup v2 file of a live instance.
func cgroupFile(l sandbox.SandboxLease, f string) string {
	b, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/pa-sandbox", l.Instance, f))
	if err != nil {
		return "unavailable: " + err.Error()
	}
	return strings.TrimSpace(string(b))
}

func cgroupKV(l sandbox.SandboxLease, f, key string) int64 {
	for _, line := range strings.Split(cgroupFile(l, f), "\n") {
		k, v, ok := strings.Cut(line, " ")
		if ok && k == key {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return -1
}

// sandboxProcs counts host processes belonging to instance (runsc/gofer/sentry).
func sandboxProcs(instance string) int {
	ents, _ := os.ReadDir("/proc")
	n := 0
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && strings.Contains(string(b), instance) {
			n++
		}
	}
	return n
}

func eth0IP(t *testing.T) string {
	t.Helper()
	ifc, err := net.InterfaceByName("eth0")
	if err != nil {
		t.Fatal(err)
	}
	as, _ := ifc.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p.Addr().String()
		}
	}
	t.Fatal("no eth0 ipv4")
	return ""
}

func smallQuota() sandbox.Quota {
	return sandbox.Quota{CPUMillis: 500, MemoryBytes: 256 << 20, PIDs: 64, DiskBytes: 32 << 20, OutputBytes: 64 << 10, WallSeconds: 30}
}
