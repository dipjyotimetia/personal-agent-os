package sandbox

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// fakeFence is a settable FenceReader.
type fakeFence struct {
	mu  sync.Mutex
	st  contracts.SystemState
	err error
}

func (f *fakeFence) Current(context.Context) (contracts.SystemState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, f.err
}

func (f *fakeFence) set(halted bool, epoch, gen int64) {
	f.mu.Lock()
	f.st = contracts.SystemState{Halted: halted, MutationEnabled: !halted, HaltGeneration: gen, RestoreEpoch: epoch,
		Revision: f.st.Revision + 1}
	f.mu.Unlock()
}

func (f *fakeFence) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

// fakeStore records mirrored rows and can simulate an outage.
type fakeStore struct {
	mu        sync.Mutex
	down      bool
	stale     bool
	failAct   bool // fail the provisioning->active update
	rows      map[contracts.UUID]SandboxLease
	events    []string
	profiles  map[string]Profile
	updateErr int
}

func newFakeStore() *fakeStore {
	return &fakeStore{rows: map[contracts.UUID]SandboxLease{}, profiles: map[string]Profile{}}
}

var errDown = errors.New("db down")

func (s *fakeStore) setDown(v bool) {
	s.mu.Lock()
	s.down = v
	s.mu.Unlock()
}

func (s *fakeStore) RegisterProfile(_ context.Context, p Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return errDown
	}
	s.profiles[p.ID] = p
	return nil
}

func (s *fakeStore) Insert(_ context.Context, l SandboxLease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return errDown
	}
	if s.stale {
		return ErrStaleFence
	}
	s.rows[l.ID] = l
	s.events = append(s.events, "provisioning")
	return nil
}

func (s *fakeStore) Update(_ context.Context, l SandboxLease, dbGen int64, event, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down || (s.failAct && event == string(StateActive)) {
		s.updateErr++
		return errDown
	}
	cur, ok := s.rows[l.ID]
	if !ok || cur.Generation != dbGen || l.Generation <= dbGen || !(cur.State == l.State || CanTransition(cur.State, l.State)) {
		return ErrCASConflict
	}
	s.rows[l.ID] = l
	s.events = append(s.events, event+":"+reason)
	return nil
}

func (s *fakeStore) row(id contracts.UUID) SandboxLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rows[id]
}

// fakeRuntime tracks instances in memory.
type fakeRuntime struct {
	mu       sync.Mutex
	alive    map[string]bool
	started  []InstanceSpec
	stopErr  error
	startErr error
	stopped  []string
	execRes  ExecResult
	evidence map[string]map[string]string
}

func (r *fakeRuntime) Evidence(instance string) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evidence[instance]
}

func (r *fakeRuntime) die(instance string, ev map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.alive, instance)
	if r.evidence == nil {
		r.evidence = map[string]map[string]string{}
	}
	r.evidence[instance] = ev
}

func newFakeRuntime() *fakeRuntime { return &fakeRuntime{alive: map[string]bool{}} }

func (r *fakeRuntime) Start(_ context.Context, spec InstanceSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.startErr != nil {
		return r.startErr
	}
	r.started = append(r.started, spec)
	r.alive[spec.Instance] = true
	return nil
}

func (r *fakeRuntime) Stop(_ context.Context, instance string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopErr != nil {
		return r.stopErr
	}
	r.stopped = append(r.stopped, instance)
	delete(r.alive, instance)
	return nil
}

func (r *fakeRuntime) Alive(_ context.Context, instance string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.alive[instance], nil
}

func (r *fakeRuntime) List(context.Context) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for k := range r.alive {
		out = append(out, k)
	}
	return out, nil
}

func (r *fakeRuntime) Exec(ctx context.Context, _ string, _ Quota, _ ExecRequest) (ExecResult, error) {
	r.mu.Lock()
	res := r.execRes
	r.mu.Unlock()
	if res.TimedOut {
		<-ctx.Done()
	}
	return res, nil
}

func (r *fakeRuntime) isAlive(instance string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.alive[instance]
}

type fakeNet struct {
	mu       sync.Mutex
	attached map[contracts.UUID]bool
}

func (n *fakeNet) Attach(_ context.Context, id contracts.UUID) (NetAttachment, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.attached == nil {
		n.attached = map[contracts.UUID]bool{}
	}
	n.attached[id] = true
	return NetAttachment{NetNSPath: "/var/run/netns/pa-test", ProxyURL: "http://10.231.0.1:3128"}, nil
}

func (n *fakeNet) Detach(_ context.Context, id contracts.UUID) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.attached, id)
	return nil
}

var testDigest = contracts.SHA256([]byte("synthetic template"))

func testProfiles() []Profile {
	return FixedProfiles(map[string]contracts.Digest{"base": testDigest})
}

type harness struct {
	t       *testing.T
	sup     *Supervisor
	clock   *fakeClock
	fence   *fakeFence
	store   *fakeStore
	rt      *fakeRuntime
	net     *fakeNet
	journal string
	scratch string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{t: t, clock: &fakeClock{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}, fence: &fakeFence{},
		store: newFakeStore(), rt: newFakeRuntime(), net: &fakeNet{}, journal: filepath.Join(dir, "journal.json"),
		scratch: filepath.Join(dir, "scratch")}
	h.fence.set(false, 0, 1)
	h.sup = h.open(true)
	return h
}

func (h *harness) open(init bool) *Supervisor {
	h.t.Helper()
	sup, err := New(Config{MaxTTL: DefaultTTL, MaxLifetime: 30 * time.Minute, ReapInterval: time.Hour, MaxActive: 3,
		Clock: h.clock.Now}, Deps{
		Journal: NewJournal(h.journal), Fence: h.fence, Store: h.store, Runtime: h.rt,
		Scratch: DirScratch{Root: h.scratch, UID: -1, GID: -1}, Network: h.net, Profiles: testProfiles(), InitJournal: init,
	})
	if err != nil {
		h.t.Fatalf("New: %v", err)
	}
	if err := sup.Start(context.Background()); err != nil {
		h.t.Fatalf("Start: %v", err)
	}
	h.t.Cleanup(sup.Close)
	return sup
}

func (h *harness) req(profile string) AcquireRequest {
	return AcquireRequest{OwnerID: contracts.NewV7(), ProfileID: profile, RunID: contracts.NewV7(),
		Quota: DefaultQuota, TTL: 2 * time.Minute, Fence: h.fence.st.Fence()}
}

func (h *harness) acquire(profile string) SandboxLease {
	h.t.Helper()
	l, err := h.sup.Acquire(context.Background(), h.req(profile))
	if err != nil {
		h.t.Fatalf("Acquire(%s): %v", profile, err)
	}
	return l
}

func wantCode(t *testing.T, err error, code contracts.ErrorCode, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: nil error, want %s", what, code)
	}
	if got := contracts.CodeOf(err); got != code {
		t.Fatalf("%s: code %s (%v), want %s", what, got, err, code)
	}
	if strings.Contains(err.Error(), "db down") {
		t.Fatalf("%s: error leaks internal cause: %v", what, err)
	}
}
