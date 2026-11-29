package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func specFor(t *testing.T, p Profile, net *NetAttachment) (ociSpec, error) {
	t.Helper()
	return buildSpec(InstanceSpec{Instance: InstancePrefix + contracts.NewV7().String(), Profile: p, Quota: DefaultQuota,
		Scratch: "/var/lib/pa-supervisor/scratch/x", Net: net}, "/var/lib/pa-supervisor/templates/base/rootfs")
}

func profile(t *testing.T, id string) Profile {
	t.Helper()
	for _, p := range testProfiles() {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no profile %s", id)
	return Profile{}
}

func TestPA08_A02_OfflineFromCreationSpec(t *testing.T) {
	code := profile(t, ProfileOfflineCode)
	s, err := specFor(t, code, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range s.Linux.Namespaces {
		if ns.Type == "network" && ns.Path != "" {
			t.Fatal("offline code joins an existing network namespace")
		}
	}
	if got := runscGlobalArgs("/r", "systrap", code); !contains(got, "--network=none") || contains(got, "--network=sandbox") ||
		contains(got, "--network=host") {
		t.Fatalf("runsc args for offline code: %v", got)
	}
	// A network attachment can never be combined with an offline profile.
	if _, err := specFor(t, code, &NetAttachment{NetNSPath: "/var/run/netns/x"}); err == nil {
		t.Fatal("offline profile accepted a network attachment")
	}
	research := profile(t, ProfilePublicResearch)
	if _, err := specFor(t, research, nil); err == nil {
		t.Fatal("egress profile built without its isolated namespace")
	}
	rs, err := specFor(t, research, &NetAttachment{NetNSPath: "/var/run/netns/pa-1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := runscGlobalArgs("/r", "systrap", research); !contains(got, "--network=sandbox") {
		t.Fatalf("research args %v", got)
	}
	found := false
	for _, ns := range rs.Linux.Namespaces {
		found = found || (ns.Type == "network" && ns.Path == "/var/run/netns/pa-1")
	}
	if !found {
		t.Fatal("research spec not in its namespace")
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestPA08_A03_SpecHasNoPrivilegeOrHostAccess(t *testing.T) {
	s, err := specFor(t, profile(t, ProfileOfflineCode), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Process.User.UID == 0 || s.Process.User.GID == 0 || !s.Process.NoNewPrivileges {
		t.Fatal("sandbox process root or may gain privileges")
	}
	c := s.Process.Capabilities
	if len(c.Bounding)+len(c.Effective)+len(c.Permitted)+len(c.Inheritable)+len(c.Ambient) != 0 {
		t.Fatalf("capabilities granted: %+v", c)
	}
	if !s.Root.Readonly {
		t.Fatal("root filesystem writable")
	}
	allowed := map[string]bool{"/proc": true, "/tmp": true, WorkDir: true}
	for _, m := range s.Mounts {
		if !allowed[m.Destination] {
			t.Errorf("unexpected mount %s", m.Destination)
		}
		if m.Type == "bind" && m.Source != "/var/lib/pa-supervisor/scratch/x" {
			t.Errorf("bind of host path %s", m.Source)
		}
		for _, o := range m.Options {
			if o == "suid" || o == "dev" || o == "exec" && m.Destination == "/tmp" {
				t.Errorf("mount %s option %s", m.Destination, o)
			}
		}
		if strings.Contains(m.Source, "docker.sock") {
			t.Fatal("docker socket mounted")
		}
	}
	r := s.Linux.Resources
	if r.Memory.Limit != DefaultQuota.MemoryBytes || r.Memory.Swap != r.Memory.Limit || r.Pids.Limit != DefaultQuota.PIDs ||
		r.CPU.Quota != DefaultQuota.CPUMillis*cpuPeriod/1000 {
		t.Fatalf("resources = %+v", r)
	}
	b, _ := json.Marshal(s)
	for _, bad := range []string{"CAP_", "privileged", "docker.sock", "\"seccomp\""} {
		if bytes.Contains(b, []byte(bad)) {
			t.Errorf("spec contains %s", bad)
		}
	}
	p := execProcess(DefaultQuota, ExecRequest{Argv: []string{"/bin/id"}, Cwd: WorkDir})
	if p.User.UID == 0 || !p.NoNewPrivileges || len(p.Capabilities.Effective) != 0 {
		t.Fatalf("exec process privileges: %+v", p)
	}
}

func TestPA08_TemplateDigest(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "bin"), 0o755))
	must(os.WriteFile(filepath.Join(root, "bin", "tool"), []byte("v1"), 0o755))
	must(os.Symlink("bin/tool", filepath.Join(root, "link")))
	d1, err := TreeDigest(root)
	must(err)
	d2, _ := TreeDigest(root)
	if d1 != d2 {
		t.Fatal("digest not deterministic")
	}
	must(os.WriteFile(filepath.Join(root, "bin", "tool"), []byte("v2"), 0o755))
	d3, _ := TreeDigest(root)
	must(os.Chmod(filepath.Join(root, "bin", "tool"), 0o700))
	d4, _ := TreeDigest(root)
	must(os.Remove(filepath.Join(root, "link")))
	must(os.Symlink("/etc/passwd", filepath.Join(root, "link")))
	d5, _ := TreeDigest(root)
	if d3 == d1 || d4 == d3 || d5 == d4 {
		t.Fatal("digest does not cover content/mode/symlink target")
	}
	must(os.Chmod(filepath.Join(root, "bin", "tool"), os.ModeSetuid|0o755))
	if _, err := TreeDigest(root); err == nil {
		t.Fatal("setuid file accepted in template")
	}
	// Runtime refuses to start with a drifted template.
	must(os.Chmod(filepath.Join(root, "bin", "tool"), 0o755))
	good, _ := TreeDigest(root)
	dir := t.TempDir()
	cfg := RunscConfig{Binary: "/usr/local/bin/runsc", StateRoot: dir + "/state", BundleRoot: dir + "/bundles",
		Templates: map[string]TemplatePin{"base": {RootFS: root, Digest: contracts.Digest(good)}}}
	if _, err := NewRunsc(cfg); err != nil {
		t.Fatalf("NewRunsc with matching pin: %v", err)
	}
	must(os.WriteFile(filepath.Join(root, "bin", "tool"), []byte("tampered"), 0o755))
	if _, err := NewRunsc(cfg); err == nil {
		t.Fatal("NewRunsc accepted a tampered template")
	}
}

// rpcHarness wraps a supervisor with an RPC handler and a fixed peer UID.
func rpcCall(t *testing.T, h *RPC, uid *uint32, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	h.Peer = func(*http.Request) (uint32, bool) {
		if uid == nil {
			return 0, false
		}
		return *uid, true
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestPA08_A03_RPCRejectsArbitraryImageMountPrivilege(t *testing.T) {
	hs := newHarness(t)
	h := &RPC{Sup: hs.sup, BrokerUIDs: map[uint32]bool{1001: true}, OperatorUIDs: map[uint32]bool{0: true}}
	broker, stranger, root := uint32(1001), uint32(4242), uint32(0)
	f := hs.fence.st.Fence()
	base := func(extra string) string {
		return `{"owner_id":"` + contracts.NewV7().String() + `","profile_id":"offline_code","run_id":"` + contracts.NewV7().String() +
			`","quota":{"cpu_millis":1000,"memory_bytes":536870912,"pids":128,"disk_bytes":209715200,"output_bytes":1048576,"wall_seconds":120},` +
			`"ttl_ns":60000000000,"fence":{"restore_epoch":` + itoa(f.RestoreEpoch) + `,"halt_generation":` + itoa(f.HaltGeneration) + `}` + extra + `}`
	}
	rec, out := rpcCall(t, h, &broker, "/v1/acquire", base(""))
	if rec.Code != 200 || out["state"] != "active" {
		t.Fatalf("valid acquire = %d %v", rec.Code, out)
	}
	for _, extra := range []string{`,"image":"evil:latest"`, `,"mounts":[{"source":"/","destination":"/host"}]`,
		`,"privileged":true`, `,"network":"host"`, `,"command":["/bin/sh"]`, `,"cap_add":["SYS_ADMIN"]`,
		`,"docker_socket":"/var/run/docker.sock"`, `,"ports":["0.0.0.0:80:80"]`, `,"Profile_ID":"x"`} {
		rec, out := rpcCall(t, h, &broker, "/v1/acquire", base(extra))
		if rec.Code != http.StatusBadRequest || out["code"] != "INVALID" {
			t.Errorf("acquire with %s = %d %v", extra, rec.Code, out)
		}
	}
	if rec, _ := rpcCall(t, h, nil, "/v1/acquire", base("")); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated peer = %d", rec.Code)
	}
	if rec, _ := rpcCall(t, h, &stranger, "/v1/acquire", base("")); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown uid = %d", rec.Code)
	}
	halt := `{"fence":{"restore_epoch":0,"halt_generation":5}}`
	if rec, _ := rpcCall(t, h, &broker, "/v1/halt", halt); rec.Code != http.StatusForbidden {
		t.Errorf("broker halt = %d", rec.Code)
	}
	if rec, _ := rpcCall(t, h, &root, "/v1/halt", halt); rec.Code != 200 {
		t.Errorf("operator halt = %d", rec.Code)
	}
	if rec, _ := rpcCall(t, h, &broker, "/v1/shell", `{}`); rec.Code != http.StatusNotFound {
		t.Errorf("unknown op = %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("GET = %d", rr.Code)
	}
	_ = time.Second
	_ = context.Background()
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
