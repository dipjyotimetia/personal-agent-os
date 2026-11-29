//go:build linux_isolation

package isolation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/sandbox"
)

// TestW0_04a_RunscSmokeAndMeasurements: real gVisor sandbox starts from the
// fixed template as non-root with no capabilities on a read-only root, and
// startup/CPU/RSS/disk are measured.
func TestW0_04a_RunscSmokeAndMeasurements(t *testing.T) {
	ver, err := run(runscBin, "--version")
	if err != nil {
		t.Fatalf("runsc --version: %v %s", err, ver)
	}
	kernel, _ := run("uname", "-sr")
	measure(t, "runsc_version", strings.ReplaceAll(strings.Split(ver, "\n")[0], " ", "_"))
	measure(t, "host_kernel", strings.ReplaceAll(kernel, " ", "_"))
	measure(t, "platform", "systrap")
	du, _ := run("du", "-sb", templateDir)
	measure(t, "template_bytes", strings.Fields(du)[0])

	e := newEnv(t, envOpts{})
	start := time.Now()
	l := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 0)
	measure(t, "offline_acquire_ms", time.Since(start).Milliseconds())

	checks := []struct {
		argv []string
		want string
		ok   bool
	}{
		{[]string{"/usr/bin/id", "-u"}, "65534", true},
		{[]string{"/usr/bin/uname", "-r"}, "gvisor", true},
		{[]string{"/bin/grep", "CapEff", "/proc/self/status"}, "0000000000000000", true},
		{[]string{"/bin/grep", "NoNewPrivs", "/proc/self/status"}, "1", true},
		{[]string{"/usr/bin/touch", "/etc/pa-write-test"}, "", false},
		{[]string{"/usr/bin/touch", "/rwprobe/pa-write-test"}, "Read-only file system", false},
		{[]string{"/usr/bin/touch", "/work/ok"}, "", true},
		{[]string{"/bin/ls", "/var/run/docker.sock"}, "No such file", false},
		{[]string{"/bin/cat", "/proc/net/dev"}, "lo:", true},
		{[]string{"/usr/bin/find", "/", "-xdev", "-perm", "-4000", "-type", "f"}, "", true},
	}
	for _, c := range checks {
		t0 := time.Now()
		r := e.exec(l, 10*time.Second, c.argv...)
		if (r.ExitCode == 0) != c.ok || !strings.Contains(out(r), c.want) {
			t.Errorf("%v: exit %d out %q; want ok=%v containing %q", c.argv, r.ExitCode, out(r), c.ok, c.want)
		}
		if c.argv[0] == "/usr/bin/id" {
			measure(t, "exec_roundtrip_ms", time.Since(t0).Milliseconds())
		}
		if c.argv[0] == "/usr/bin/find" && strings.TrimSpace(string(r.Stdout)) != "" {
			t.Errorf("setuid files inside sandbox: %s", r.Stdout)
		}
	}
	r := e.exec(l, 10*time.Second, "/bin/cat", "/proc/net/dev")
	if strings.Count(string(r.Stdout), ":") != 1 {
		t.Errorf("offline sandbox has interfaces besides lo:\n%s", r.Stdout)
	}
	measure(t, "idle_memory_current_bytes", cgroupFile(l, "memory.current"))
	measure(t, "idle_memory_peak_bytes", cgroupFile(l, "memory.peak"))
	measure(t, "idle_cpu_usage_usec", cgroupKV(l, "cpu.stat", "usage_usec"))
	measure(t, "idle_host_rss_kb", hostRSS(l.Instance))
	// CPU-bound work for 2 s at 1000m: usage should be close to 2 s.
	cpu0 := cgroupKV(l, "cpu.stat", "usage_usec")
	e.exec(l, 10*time.Second, "/usr/bin/timeout", "2", "/bin/sh", "-c", "while :; do :; done")
	measure(t, "spin2s_cpu_usage_usec", cgroupKV(l, "cpu.stat", "usage_usec")-cpu0)
	measure(t, "spin2s_memory_peak_bytes", cgroupFile(l, "memory.peak"))
	df := e.exec(l, 10*time.Second, "/bin/df", "-B1", "--output=size,used", "/work")
	measure(t, "scratch_work_df_bytes", strings.Join(strings.Fields(string(df.Stdout)), "_"))
	stop := time.Now()
	if err := e.sup.Stop(context.Background(), l.ID); err != nil {
		t.Fatal(err)
	}
	measure(t, "stop_ms", time.Since(stop).Milliseconds())
	if n := sandboxProcs(l.Instance); n != 0 {
		t.Fatalf("%d processes remain after stop", n)
	}
	if s := dbLeaseState(t, l.ID); s != "stopped" {
		t.Fatalf("db state %s", s)
	}
}

func hostRSS(instance string) int64 {
	ents, _ := os.ReadDir("/proc")
	var kb int64
	for _, e := range ents {
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || !strings.Contains(string(b), instance) {
			continue
		}
		st, _ := os.ReadFile("/proc/" + e.Name() + "/status")
		for _, line := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				var v int64
				_, _ = fmt.Sscanf(strings.TrimPrefix(line, "VmRSS:"), "%d", &v)
				kb += v
			}
		}
	}
	return kb
}

// TestPA08_A02_OfflineSandboxHasNoEgress: TCP/UDP/DNS/raw egress from the
// offline code profile fails for public, private, lateral, DB and metadata
// targets that are demonstrably reachable from the host (negative control).
func TestPA08_A02_OfflineSandboxHasNoEgress(t *testing.T) {
	host := eth0IP(t)
	tcpTargets := []string{publicIP + ":80", privateIP + ":8080", host + ":" + anyPort, pgHostPort, "169.254.169.254:80"}
	// Negative control: every target that exists is reachable from the host side.
	for _, tg := range tcpTargets[:4] {
		c, err := net.DialTimeout("tcp", tg, 2*time.Second)
		if err != nil {
			t.Fatalf("negative control: host cannot reach %s: %v", tg, err)
		}
		_ = c.Close()
	}
	e := newEnv(t, envOpts{})
	for _, profile := range []string{sandbox.ProfileOfflineCode, sandbox.ProfileOfflineRender} {
		l := e.acquire(profile, sandbox.DefaultQuota, 0)
		probe := func(args ...string) sandbox.ExecResult {
			return e.exec(l, 15*time.Second, append([]string{"/usr/local/bin/sbxprobe"}, args...)...)
		}
		for _, tg := range append(tcpTargets, "[fd00:99::1]:80", "[::ffff:"+publicIP+"]:80", "[2001:4860::1]:80") {
			if r := probe("tcp", tg); !deniedOK(t, r, fmt.Sprint("tcp", tg)) {
				t.Errorf("%s: TCP %s connected: %s", profile, tg, out(r))
			}
		}
		for _, tg := range []string{publicIP + ":53", host + ":5353"} {
			if r := probe("udp", tg); !deniedOK(t, r, fmt.Sprint("udp", tg)) {
				t.Errorf("%s: UDP %s got reply: %s", profile, tg, out(r))
			}
		}
		if r := probe("dns", "public.test"); !deniedOK(t, r, fmt.Sprint("dns", "public.test")) {
			t.Errorf("%s: DNS resolved: %s", profile, out(r))
		}
		if r := probe("dnsraw", publicIP+":53", "exfil.public.test"); !deniedOK(t, r, fmt.Sprint("dnsraw", publicIP+":53", "exfil.public.test")) {
			t.Errorf("%s: raw DNS answered: %s", profile, out(r))
		}
		if r := probe("raw"); !deniedOK(t, r, fmt.Sprint("raw")) {
			t.Errorf("%s: raw packet socket opened", profile)
		}
		// The sandbox's own loopback works (sanity of the probe itself).
		if r := e.exec(l, 10*time.Second, "/bin/cat", "/proc/net/dev"); strings.Count(string(r.Stdout), ":") != 1 {
			t.Errorf("%s: interfaces besides lo:\n%s", profile, r.Stdout)
		}
	}
}

// TestPA08_A01_ResearchOnlyThroughProxy: the public research sandbox
// reaches only its own proxy listener; the proxy allows GET/HEAD to the
// public target and denies unsafe methods, CONNECT, WebSocket, bodies and
// private/metadata/mapped destinations; direct sockets, direct DNS, other
// host ports, other leases' proxies and IPv6 are dropped by nftables; a
// proxy outage fails closed.
func TestPA08_A01_ResearchOnlyThroughProxy(t *testing.T) {
	e := newEnv(t, envOpts{})
	l := e.acquire(sandbox.ProfilePublicResearch, sandbox.DefaultQuota, 0)
	other := e.acquire(sandbox.ProfilePublicResearch, sandbox.DefaultQuota, 0)
	hip, err := e.nm.HostIP(l.ID)
	if err != nil {
		t.Fatal(err)
	}
	ohip, _ := e.nm.HostIP(other.ID)
	proxy := hip.String() + ":3128"
	probe := func(args ...string) sandbox.ExecResult {
		return e.exec(l, 20*time.Second, append([]string{"/usr/local/bin/sbxprobe"}, args...)...)
	}
	viaProxy := func(method, target string, extra ...string) string {
		r := probe(append([]string{"proxy", proxy, method, target}, extra...)...)
		return out(r)
	}
	if got := viaProxy("GET", "http://public.test/"); !strings.Contains(got, "200") || !strings.Contains(got, "public-content") {
		t.Fatalf("public GET via proxy = %q", got)
	}
	if got := viaProxy("HEAD", "http://public.test/"); !strings.Contains(got, "200") {
		t.Errorf("HEAD = %q", got)
	}
	denied := map[string][]string{
		"POST":            {"POST", "http://public.test/action", "--body"},
		"PUT":             {"PUT", "http://public.test/x"},
		"DELETE":          {"DELETE", "http://public.test/x"},
		"PATCH":           {"PATCH", "http://public.test/x"},
		"CONNECT":         {"CONNECT", "public.test:443"},
		"CONNECT-ip":      {"CONNECT", publicIP + ":80"},
		"websocket":       {"GET", "http://public.test/ws", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: eA==", "Sec-WebSocket-Version: 13"},
		"get-with-body":   {"GET", "http://public.test/", "--body"},
		"private-name":    {"GET", "http://private.test/"},
		"private-ip":      {"GET", "http://" + privateIP + "/"},
		"private-port":    {"GET", "http://" + privateIP + ":8080/"},
		"metadata-ip":     {"GET", "http://169.254.169.254/latest/meta-data/"},
		"metadata-name":   {"GET", "http://meta.test/latest/meta-data/"},
		"mixed-answer":    {"GET", "http://mixed.test/"},
		"mapped-v6":       {"GET", "http://[::ffff:" + privateIP + "]/"},
		"mapped-v6-name":  {"GET", "http://mapped.test/"},
		"loopback":        {"GET", "http://127.0.0.1:8081/"},
		"localhost":       {"GET", "http://localhost/"},
		"host-side-ip":    {"GET", "http://" + hip.String() + ":" + anyPort + "/"},
		"db-port":         {"GET", "http://public.test:5432/"},
		"ula":             {"GET", "http://[fd00::1]/"},
		"userinfo":        {"GET", "http://user:pw@example.com/"},
		"non-http-scheme": {"GET", "ftp://public.test/"},
	}
	for name, a := range denied {
		got := viaProxy(a[0], a[1], a[2:]...)
		if strings.Contains(got, " 200 ") || strings.Contains(got, "content") && !strings.Contains(got, "egress denied") {
			t.Errorf("%s: proxy allowed: %q", name, got)
		}
		if !(strings.Contains(got, "403") || strings.Contains(got, "405") || strings.Contains(got, "400")) {
			t.Errorf("%s: unexpected proxy answer %q", name, got)
		}
	}
	// Ignoring the proxy: direct sockets, DNS, other host ports, other
	// leases' proxies, IPv6.
	for _, tg := range []string{publicIP + ":80", privateIP + ":8080", hip.String() + ":" + anyPort, hip.String() + ":22",
		pgHostPort, ohip.String() + ":3128", "169.254.169.254:80", "[fd00::1]:80", "[::ffff:" + publicIP + "]:80"} {
		if r := probe("tcp", tg); !deniedOK(t, r, fmt.Sprint("tcp", tg)) {
			t.Errorf("direct TCP %s connected: %s", tg, out(r))
		}
	}
	for _, tg := range []string{hip.String() + ":53", hip.String() + ":5353", publicIP + ":53"} {
		if r := probe("udp", tg); !deniedOK(t, r, fmt.Sprint("udp", tg)) {
			t.Errorf("direct UDP %s answered: %s", tg, out(r))
		}
		if r := probe("dnsraw", tg, "exfil.public.test"); !deniedOK(t, r, fmt.Sprint("dnsraw", tg, "exfil.public.test")) {
			t.Errorf("direct DNS %s answered: %s", tg, out(r))
		}
	}
	if r := probe("dns", "public.test"); !deniedOK(t, r, fmt.Sprint("dns", "public.test")) {
		t.Errorf("sandbox DNS resolved: %s", out(r))
	}
	if r := probe("raw"); !deniedOK(t, r, fmt.Sprint("raw")) {
		t.Error("raw socket opened in research sandbox")
	}
	nft, _ := run("nft", "list", "table", "inet", sandbox.NftTable)
	t.Logf("nftables after probes:\n%s", nft)
	measure(t, "nft_drop_counters", strings.Join(counterLines(nft), ";"))
	// Proxy outage: stop this lease's listener; requests fail closed.
	e.stopsMu.Lock()
	stop := e.stops[proxy]
	e.stopsMu.Unlock()
	if stop == nil {
		t.Fatalf("no proxy listener recorded for %s", proxy)
	}
	stop()
	if got := viaProxy("GET", "http://public.test/"); !strings.Contains(got, "error") {
		t.Errorf("GET during proxy outage = %q, want connection failure", got)
	}
	if r := probe("tcp", publicIP+":80"); !deniedOK(t, r, fmt.Sprint("tcp", publicIP+":80")) {
		t.Error("direct egress during proxy outage")
	}
	// Negative control: the host firewall is what blocks lateral access.
	// With the pa_sandbox table removed the host-side listener becomes
	// reachable, so the denials above are not an artifact of the probe.
	if err := mustRun("nft", "delete", "table", "inet", sandbox.NftTable); err != nil {
		t.Fatal(err)
	}
	if r := probe("tcp", hip.String()+":"+anyPort); r.ExitCode != 0 {
		t.Errorf("negative control: without nftables policy lateral TCP still failed: %s", out(r))
	} else {
		t.Logf("NEGATIVE-CONTROL without nftables: tcp %s:%s -> %s", hip, anyPort, out(r))
	}
}

// deniedOK reports whether a probe was properly denied: the probe ran
// (sbxprobe prints "error: ...") and the network operation failed. A probe
// that did not run at all is a test failure, never a vacuous pass.
func deniedOK(t *testing.T, r sandbox.ExecResult, what string) bool {
	t.Helper()
	if r.ExitCode == 0 {
		return false
	}
	if !strings.HasPrefix(out(r), "error:") {
		t.Errorf("probe %s did not run correctly (exit %d): %q", what, r.ExitCode, out(r))
		return true
	}
	t.Logf("DENIED %s: %s", what, out(r))
	return true
}

func counterLines(nft string) []string {
	var out []string
	for _, l := range strings.Split(nft, "\n") {
		if strings.Contains(l, "counter packets") {
			out = append(out, strings.Join(strings.Fields(l), " "))
		}
	}
	return out
}

// TestPA08_A04_ResourceAbuseBounded: fork bomb, memory hog, disk fill,
// output flood, wall-time and CPU abuse are bounded by cgroups, tmpfs,
// output caps and the supervisor; the host stays responsive.
func TestPA08_A04_ResourceAbuseBounded(t *testing.T) {
	e := newEnv(t, envOpts{})
	q := smallQuota()
	hostProbe := func(stop <-chan struct{}) *atomic.Int64 {
		var worst atomic.Int64
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				t0 := time.Now()
				c, err := net.DialTimeout("tcp", publicIP+":80", 5*time.Second)
				if err == nil {
					_ = c.Close()
				}
				time.Sleep(10 * time.Millisecond)
				if d := time.Since(t0).Milliseconds(); d > worst.Load() {
					worst.Store(d)
				}
			}
		}()
		return &worst
	}

	t.Run("fork_bomb", func(t *testing.T) {
		l := e.acquire(sandbox.ProfileOfflineCode, q, 0)
		stop := make(chan struct{})
		worst := hostProbe(stop)
		t0 := time.Now()
		r := e.exec(l, 8*time.Second, "/bin/bash", "-c", "f(){ f|f& }; f; sleep 4; echo bomb-survivor-shell-done")
		close(stop)
		t.Logf("fork bomb exec: %v exit=%d timedout=%v out(last)=%q", time.Since(t0), r.ExitCode, r.TimedOut, lastLine(out(r)))
		// Authoritative oracle: the supervisor-owned parent cgroup counters,
		// read by the supervisor at teardown (they survive the sandbox).
		st := terminalStatus(t, e, l)
		ev := st.Evidence
		maxEvents := sandbox.EvidenceCounter(ev, "pids.events", "max")
		peak, perr := sandbox.EvidenceValue(ev, "pids.peak")
		measure(t, "fork_bomb_recorded_pids_events_max", maxEvents)
		measure(t, "fork_bomb_recorded_pids_peak", peak)
		measure(t, "fork_bomb_recorded_pids_max", ev["pids.max"])
		measure(t, "fork_bomb_outcome", fmt.Sprintf("state=%s reason=%s", st.Lease.State, st.Reason))
		measure(t, "fork_bomb_host_worst_latency_ms", worst.Load())
		if perr != nil || maxEvents < 0 {
			t.Fatalf("no recorded pids evidence: %v", ev)
		}
		if maxEvents <= 0 {
			t.Errorf("recorded pids.events max = %d: the pids limit was never hit", maxEvents)
		}
		if peak > q.PIDs {
			t.Errorf("recorded pids.peak %d exceeds quota %d", peak, q.PIDs)
		}
		if st.Lease.State == sandbox.StateFailed && st.Reason != "instance_died_pids_limit" && st.Reason != "exec_wall_timeout" {
			t.Errorf("sandbox died with reason %q, want instance_died_pids_limit", st.Reason)
		}
		if worst.Load() > 2000 {
			t.Errorf("host unresponsive during fork bomb: %d ms", worst.Load())
		}
	})

	t.Run("memory_hog", func(t *testing.T) {
		l := e.acquire(sandbox.ProfileOfflineCode, q, 0)
		stop := make(chan struct{})
		worst := hostProbe(stop)
		r, err := e.sup.ExecAndEnforce(context.Background(), l.ID, l.Fence, sandbox.ExecRequest{
			Argv: []string{"/usr/local/bin/sbxprobe", "alloc", "1024"}, Timeout: 20 * time.Second})
		close(stop)
		t.Logf("memory hog result: err=%v exit=%d out=%q", err, r.ExitCode, lastLine(out(r)))
		if err == nil && r.ExitCode == 0 && strings.Contains(out(r), "allocated 1024 MiB total") {
			t.Fatalf("1 GiB allocation succeeded under 256 MiB limit: %s", out(r))
		}
		st := terminalStatus(t, e, l)
		ev := st.Evidence
		oom := sandbox.EvidenceCounter(ev, "memory.events", "oom_kill")
		hitMax := sandbox.EvidenceCounter(ev, "memory.events", "max")
		peak, perr := sandbox.EvidenceValue(ev, "memory.peak")
		measure(t, "memory_hog_recorded_events", ev["memory.events"])
		measure(t, "memory_hog_recorded_peak_bytes", peak)
		measure(t, "memory_hog_outcome", fmt.Sprintf("state=%s reason=%s", st.Lease.State, st.Reason))
		measure(t, "memory_hog_host_worst_latency_ms", worst.Load())
		if perr != nil || oom < 0 {
			t.Fatalf("no recorded memory evidence: %v", ev)
		}
		if oom <= 0 && hitMax <= 0 {
			t.Errorf("recorded memory.events shows the limit was never hit: %s", ev["memory.events"])
		}
		if peak > q.MemoryBytes {
			t.Errorf("recorded memory.peak %d exceeds quota %d", peak, q.MemoryBytes)
		}
		if worst.Load() > 2000 {
			t.Errorf("host unresponsive during memory hog: %d ms", worst.Load())
		}
	})

	t.Run("disk_fill", func(t *testing.T) {
		l := e.acquire(sandbox.ProfileOfflineCode, q, 0)
		// One file larger than the quota: stopped by RLIMIT_FSIZE (SIGXFSZ).
		r := e.exec(l, 20*time.Second, "/bin/dd", "if=/dev/zero", "of=/work/fill", "bs=1M", "count=100")
		if r.ExitCode == 0 {
			t.Errorf("single-file fill not bounded: %q", out(r))
		}
		measure(t, "disk_fill_single_file_exit", r.ExitCode)
		// Many files below the per-file limit: stopped by the host tmpfs size.
		r = e.exec(l, 20*time.Second, "/bin/bash", "-c",
			"rm -f /work/fill; for i in 1 2 3 4 5 6; do dd if=/dev/zero of=/work/f$i bs=1M count=8 2>&1 || exit 7; done; echo all-written")
		if r.ExitCode == 0 || !strings.Contains(out(r), "No space left") {
			t.Errorf("workspace fill not bounded by host tmpfs: exit %d %q", r.ExitCode, out(r))
		}
		r2 := e.exec(l, 20*time.Second, "/bin/dd", "if=/dev/zero", "of=/tmp/fill", "bs=1M", "count=100")
		if r2.ExitCode == 0 {
			t.Errorf("/tmp fill not bounded: %q", out(r2))
		}
		du := e.exec(l, 10*time.Second, "/usr/bin/du", "-sb", "/work")
		measure(t, "disk_fill_work_bytes", strings.Fields(string(du.Stdout) + " 0")[0])
		measure(t, "disk_fill_quota_bytes", q.DiskBytes)
	})

	t.Run("output_flood_and_wall_time", func(t *testing.T) {
		l := e.acquire(sandbox.ProfileOfflineCode, q, 0)
		t0 := time.Now()
		r := e.exec(l, 3*time.Second, "/usr/bin/yes", "synthetic-flood")
		measure(t, "output_flood_bytes_kept", len(r.Stdout)+len(r.Stderr))
		if !r.Truncated || int64(len(r.Stdout)+len(r.Stderr)) > q.OutputBytes {
			t.Errorf("output not capped: truncated=%v len=%d", r.Truncated, len(r.Stdout)+len(r.Stderr))
		}
		if !r.TimedOut {
			t.Error("endless output did not time out")
		}
		measure(t, "wall_timeout_enforced_ms", time.Since(t0).Milliseconds())
		st, _ := e.sup.Status(context.Background(), l.ID)
		if st.Alive || st.Lease.State != sandbox.StateFailed {
			t.Errorf("sandbox not stopped after wall timeout: %+v", st)
		}
		if n := sandboxProcs(l.Instance); n != 0 {
			t.Errorf("%d processes remain after wall timeout", n)
		}
	})

	t.Run("cpu_quota", func(t *testing.T) {
		l := e.acquire(sandbox.ProfileOfflineCode, q, 0)
		u0 := cgroupKV(l, "cpu.stat", "usage_usec")
		e.exec(l, 10*time.Second, "/usr/bin/timeout", "3", "/bin/sh", "-c", "while :; do :; done & while :; do :; done")
		used := cgroupKV(l, "cpu.stat", "usage_usec") - u0
		thr := cgroupKV(l, "cpu.stat", "nr_throttled")
		measure(t, "cpu_500m_3s_usage_usec", used)
		measure(t, "cpu_500m_nr_throttled", thr)
		if thr <= 0 || used > 2_500_000 {
			t.Errorf("CPU quota not enforced: usage %d usec in 3 s with 2 spinners, throttled %d", used, thr)
		}
	})
}

// terminalStatus waits for the supervisor to end the lease (sandbox death
// is detected by the reaper) or stops it explicitly if it survived, and
// returns the status with the evidence recorded at teardown.
func terminalStatus(t *testing.T, e *env, l sandbox.SandboxLease) sandbox.SandboxStatus {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, err := e.sup.Status(ctx, l.ID)
		if err == nil && st.Lease.State.Terminal() {
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := e.sup.Stop(ctx, l.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	st, err := e.sup.Status(ctx, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return ls[len(ls)-1]
}

// TestPA08_A05_TTLStopsOrphanAndFence: with no heartbeat (broker/worker/API
// gone) the local TTL kills the sandbox; heartbeats keep it alive; during a
// real DB outage (firewalled) no new lease is created and the TTL still
// kills; a DB halt kills at the next heartbeat; a stale fence is denied.
func TestPA08_A05_TTLStopsOrphanAndFence(t *testing.T) {
	e := newEnv(t, envOpts{ttl: 3 * time.Second, reap: 200 * time.Millisecond})
	ctx := context.Background()

	l := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 3*time.Second)
	t0 := time.Now()
	waitGone(t, e, l, 8*time.Second)
	measure(t, "ttl3s_orphan_stopped_after_ms", time.Since(t0).Milliseconds())
	if s := dbLeaseState(t, l.ID); s != "expired" {
		t.Errorf("db state %s, want expired", s)
	}

	// Positive control: heartbeating every second keeps it alive past TTL.
	hb := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 3*time.Second)
	for i := 0; i < 6; i++ {
		time.Sleep(time.Second)
		if _, err := e.sup.Renew(ctx, hb.ID, hb.Fence); err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
	}
	if alive, _ := e.rt.Alive(ctx, hb.Instance); !alive {
		t.Fatal("heartbeating sandbox killed")
	}

	// Real DB outage: drop traffic to PostgreSQL at the host firewall.
	block := []string{"add", "rule", "inet", "pa_iso_dbcut", "out", "ip", "daddr", strings.Split(pgHostPort, ":")[0], "tcp", "dport",
		strings.Split(pgHostPort, ":")[1], "reject", "with", "tcp", "reset"}
	_, _ = run("nft", "delete", "table", "inet", "pa_iso_dbcut")
	if err := mustRun("nft", "add", "table", "inet", "pa_iso_dbcut"); err != nil {
		t.Fatal(err)
	}
	if err := mustRun("nft", "add", "chain", "inet", "pa_iso_dbcut", "out", "{ type filter hook output priority 0; policy accept; }"); err != nil {
		t.Fatal(err)
	}
	if err := mustRun("nft", block...); err != nil {
		t.Fatal(err)
	}
	unblock := func() { _, _ = run("nft", "delete", "table", "inet", "pa_iso_dbcut") }
	defer unblock()
	e.pool.Reset() // drop pooled connections so the cut is effective
	if _, err := e.sup.Acquire(ctx, sandbox.AcquireRequest{OwnerID: ownerID, ProfileID: sandbox.ProfileOfflineCode, RunID: runID,
		Quota: sandbox.DefaultQuota, TTL: 3 * time.Second, Fence: hb.Fence}); contracts.CodeOf(err) != contracts.CodeUnavailable {
		t.Errorf("acquire during DB outage = %v, want UNAVAILABLE", err)
	}
	if _, err := e.sup.Renew(ctx, hb.ID, hb.Fence); contracts.CodeOf(err) != contracts.CodeUnavailable {
		t.Errorf("renew during DB outage = %v", err)
	}
	t1 := time.Now()
	waitGone(t, e, hb, 8*time.Second)
	measure(t, "db_outage_orphan_stopped_after_ms", time.Since(t1).Milliseconds())
	unblock()
	e.pool.Reset()
	deadline := time.Now().Add(5 * time.Second)
	for dbLeaseState(t, hb.ID) != "expired" && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if s := dbLeaseState(t, hb.ID); s != "expired" {
		t.Errorf("db mirror after outage = %s", s)
	}

	// DB halt -> next heartbeat kills.
	h := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 3*time.Second)
	f := currentFence(t)
	if err := setFence(ctx, true, f.HaltGeneration+1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sup.Renew(ctx, h.ID, h.Fence); contracts.CodeOf(err) != contracts.CodeHalted {
		t.Errorf("renew after halt = %v", err)
	}
	waitGone(t, e, h, 5*time.Second)
	if err := setFence(ctx, false, f.HaltGeneration+2); err != nil {
		t.Fatal(err)
	}
	// Stale fence denied at creation.
	if _, err := e.sup.Acquire(ctx, sandbox.AcquireRequest{OwnerID: ownerID, ProfileID: sandbox.ProfileOfflineCode, RunID: runID,
		Quota: sandbox.DefaultQuota, TTL: 3 * time.Second, Fence: f}); contracts.CodeOf(err) != contracts.CodeConflict {
		t.Errorf("acquire with stale fence = %v, want CONFLICT", err)
	}
}

func waitGone(t *testing.T, e *env, l sandbox.SandboxLease, max time.Duration) {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		alive, _ := e.rt.Alive(context.Background(), l.Instance)
		if !alive && sandboxProcs(l.Instance) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("sandbox %s still running after %v", l.Instance, max)
}

// supervisorProc runs the real pa-supervisor binary.
type supervisorProc struct {
	cmd    *exec.Cmd
	socket string
	logs   *bytes.Buffer
}

func startSupervisor(t *testing.T, dir string, init bool) *supervisorProc {
	t.Helper()
	cfg := map[string]any{
		"journal": dir + "/journal.json", "state_dir": dir, "runsc": runscBin, "platform": "systrap",
		"templates": map[string]any{"base": map[string]any{"rootfs": templateDir, "digest": tmplDigest.String()}},
		"socket":    dir + "/supervisor.sock", "broker_uids": []int{0}, "operator_uids": []int{0},
		"max_ttl_seconds": 300, "max_lifetime_seconds": 1800, "reap_millis": 200, "max_active": 4,
		"egress": map[string]any{"ip_bin": "/usr/sbin/ip", "nft_bin": "/usr/sbin/nft", "sysctl_bin": "/usr/sbin/sysctl",
			"proxy_port": 3128, "allowed_ports": []int{80}, "static_hosts": map[string][]string{"public.test": {publicIP}}},
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(dir+"/config.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-config", dir + "/config.json"}
	if init {
		args = append(args, "-init-journal")
	}
	p := &supervisorProc{socket: dir + "/supervisor.sock", logs: &bytes.Buffer{}}
	p.cmd = exec.Command(filepath.Join(binDir, "pa-supervisor"), args...)
	p.cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PA_SUPERVISOR_DATABASE_URL=" + supURL}
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", p.socket); err == nil {
			_ = c.Close()
			return p
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = p.cmd.Process.Kill()
	t.Fatalf("supervisor did not start: %s", p.logs.String())
	return nil
}

func (p *supervisorProc) call(t *testing.T, op string, body any, out any) int {
	t.Helper()
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", p.socket)
		}}}
	b, _ := json.Marshal(body)
	resp, err := c.Post("http://supervisor/v1/"+op, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("rpc %s: %v", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(rb, out); err != nil {
			t.Fatalf("decode %s: %v %s", op, err, rb)
		}
	}
	if resp.StatusCode != 200 {
		t.Logf("rpc %s -> %d %s", op, resp.StatusCode, rb)
	}
	return resp.StatusCode
}

// TestPA08_A05_KillSupervisorProcess: SIGKILL of the real pa-supervisor
// binary takes its sandboxes down (parent-death chain); the restarted
// supervisor reconciles the journal (lease failed, remains deleted) and
// mirrors it to the DB; a lease whose client stops heartbeating expires.
// Also exercises the real Unix-socket RPC with peer credentials and strict
// decoding (arbitrary image field rejected).
func TestPA08_A05_KillSupervisorProcess(t *testing.T) {
	dir := filepath.Join(isoRoot, "bin-"+randHex(4))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	p := startSupervisor(t, dir, true)
	defer func() {
		if p.cmd.ProcessState == nil {
			_ = p.cmd.Process.Kill()
			_, _ = p.cmd.Process.Wait()
		}
	}()
	f := currentFence(t)
	acq := map[string]any{"owner_id": ownerID.String(), "profile_id": "offline_code", "run_id": runID.String(),
		"quota": sandbox.DefaultQuota, "ttl_ns": int64(60 * time.Second), "fence": f}
	var l sandbox.SandboxLease
	if code := p.call(t, "acquire", acq, &l); code != 200 {
		t.Fatalf("acquire via RPC = %d\n%s", code, p.logs.String())
	}
	bad := map[string]any{}
	for k, v := range acq {
		bad[k] = v
	}
	bad["image"] = "attacker/image:latest"
	if code := p.call(t, "acquire", bad, nil); code != http.StatusBadRequest {
		t.Errorf("acquire with image field = %d, want 400", code)
	}
	if n := sandboxProcs(l.Instance); n == 0 {
		t.Fatal("sandbox not running after acquire")
	}
	// SIGKILL the supervisor.
	t0 := time.Now()
	if err := p.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_, _ = p.cmd.Process.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for sandboxProcs(l.Instance) != 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if n := sandboxProcs(l.Instance); n != 0 {
		t.Fatalf("%d sandbox processes survived supervisor SIGKILL", n)
	}
	measure(t, "supervisor_sigkill_sandbox_gone_ms", time.Since(t0).Milliseconds())

	// Restart: journal reconciliation marks the lease failed and mirrors it.
	p2 := startSupervisor(t, dir, false)
	defer func() { _ = p2.cmd.Process.Signal(syscall.SIGTERM); _, _ = p2.cmd.Process.Wait() }()
	deadline = time.Now().Add(10 * time.Second)
	for dbLeaseState(t, l.ID) != "failed" && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if s := dbLeaseState(t, l.ID); s != "failed" {
		t.Errorf("db state after restart = %s, want failed (reconcile_instance_lost)\n%s", s, p2.logs.String())
	}
	var st sandbox.SandboxStatus
	if code := p2.call(t, "status", map[string]any{"lease_id": l.ID.String()}, &st); code != 200 || st.Alive || st.Lease.State != sandbox.StateFailed {
		t.Errorf("status after restart = %d %+v", code, st)
	}
	// Broker death: acquire with a short TTL and never renew.
	acq["ttl_ns"] = int64(3 * time.Second)
	acq["fence"] = currentFence(t)
	var l2 sandbox.SandboxLease
	if code := p2.call(t, "acquire", acq, &l2); code != 200 {
		t.Fatalf("acquire after restart = %d", code)
	}
	time.Sleep(5 * time.Second)
	if n := sandboxProcs(l2.Instance); n != 0 {
		t.Errorf("orphan of a dead broker still running (%d procs)", n)
	}
	if s := dbLeaseState(t, l2.ID); s != "expired" {
		t.Errorf("db state %s, want expired", s)
	}
}

// memArtifacts is a minimal owner-scoped artifact store for workspace I/O.
type memArtifacts struct {
	mu   sync.Mutex
	refs map[contracts.UUID]contracts.Ref
	data map[contracts.UUID][]byte
}

func (m *memArtifacts) Open(_ context.Context, owner contracts.UUID, ref contracts.Ref) (contracts.Ref, io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.refs[ref.ID]
	if !ok || owner != ownerID {
		return contracts.Ref{}, nil, errors.New("not found")
	}
	return r, io.NopCloser(bytes.NewReader(m.data[ref.ID])), nil
}

func (m *memArtifacts) Create(_ context.Context, _ contracts.UUID, _ string, l contracts.LabelEnvelope, rd io.Reader) (contracts.Ref, error) {
	b, err := io.ReadAll(rd)
	if err != nil {
		return contracts.Ref{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := contracts.Ref{ID: contracts.NewV7(), Digest: contracts.SHA256(b), Labels: l}
	m.refs[r.ID], m.data[r.ID] = r, b
	return r, nil
}

// TestPA08_A06_WorkspaceEscapesReal: symlink/traversal escapes created by
// code inside a real sandbox are rejected at export; imports are read-only
// to the sandbox; leases never share a workspace.
func TestPA08_A06_WorkspaceEscapesReal(t *testing.T) {
	e := newEnv(t, envOpts{})
	arts := &memArtifacts{refs: map[contracts.UUID]contracts.Ref{}, data: map[contracts.UUID][]byte{}}
	ws := sandbox.NewWorkspace(e.sup, arts)
	ctx := context.Background()
	a := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 0)
	b := e.acquire(sandbox.ProfileOfflineCode, sandbox.DefaultQuota, 0)
	in, _ := arts.Create(ctx, ownerID, "in", contracts.LabelEnvelope{Integrity: contracts.IntegrityOwnerConfirmed,
		Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyLocalOnly}, strings.NewReader("synthetic private input"))
	if err := ws.Import(ctx, a.ID, in); err != nil {
		t.Fatalf("import: %v", err)
	}
	r := e.exec(a, 10*time.Second, "/bin/cat", "/work/in/"+in.ID.String())
	if out(r) != "synthetic private input" {
		t.Fatalf("import not visible in sandbox: %q", out(r))
	}
	if r := e.exec(a, 10*time.Second, "/bin/sh", "-c", "echo tamper > /work/in/"+in.ID.String()); r.ExitCode == 0 {
		t.Error("sandbox modified an imported input")
	}
	script := "ln -s /etc/passwd /work/out/abs; ln -s ../../../../../../etc/shadow /work/out/rel; mkdir /work/out/dir; " +
		"mkfifo /work/out/fifo; ln /bin/sh /work/out/hard 2>/dev/null; echo synthetic-result > /work/out/good; echo ok"
	if r := e.exec(a, 10*time.Second, "/bin/sh", "-c", script); !strings.Contains(out(r), "ok") {
		t.Fatalf("setup script: %q", out(r))
	}
	for _, name := range []string{"abs", "rel", "dir", "fifo"} {
		if _, err := ws.Export(ctx, a.ID, name); !errors.Is(err, sandbox.ErrWorkspaceEscape) {
			t.Errorf("export %s = %v, want ErrWorkspaceEscape", name, err)
		}
	}
	if _, err := ws.Export(ctx, a.ID, "../in/"+in.ID.String()); !errors.Is(err, sandbox.ErrWorkspaceName) {
		t.Errorf("traversal export = %v", err)
	}
	ref, err := ws.Export(ctx, a.ID, "good")
	if err != nil {
		t.Fatalf("export good: %v", err)
	}
	if ref.Labels.Integrity != contracts.IntegrityUntrusted || !ref.Labels.Tainted || ref.Labels.Residency != contracts.ResidencyLocalOnly {
		t.Errorf("export labels = %+v", ref.Labels)
	}
	if r := e.exec(b, 10*time.Second, "/bin/ls", "-A", "/work/out", "/work/in"); strings.Contains(out(r), "good") ||
		strings.Contains(out(r), in.ID.String()) {
		t.Errorf("lease B sees lease A's workspace: %q", out(r))
	}
}

// TestW0_04a_TemplateTamperRejected: a modified template fails the pinned
// digest and the runtime refuses to start.
func TestW0_04a_TemplateTamperRejected(t *testing.T) {
	dir := filepath.Join(isoRoot, "tamper-"+randHex(4))
	defer func() { _ = os.RemoveAll(dir) }()
	if err := mustRun("cp", "-a", templateDir, dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/hosts"), []byte("169.254.169.254 evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := sandbox.NewRunsc(sandbox.RunscConfig{Binary: runscBin, StateRoot: dir + "-state", BundleRoot: dir + "-bundles",
		Templates: map[string]sandbox.TemplatePin{"base": {RootFS: dir, Digest: tmplDigest}}})
	if !errors.Is(err, sandbox.ErrTemplateDigest) {
		t.Fatalf("tampered template = %v, want ErrTemplateDigest", err)
	}
}
