package sandbox

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func TestPA08_LeaseTransitions(t *testing.T) {
	legal := map[[2]LeaseState]bool{
		{StateProvisioning, StateActive}: true, {StateProvisioning, StateStopping}: true,
		{StateProvisioning, StateExpired}: true, {StateProvisioning, StateFailed}: true,
		{StateActive, StateStopping}: true, {StateActive, StateExpired}: true, {StateActive, StateFailed}: true,
		{StateStopping, StateStopped}: true, {StateStopping, StateExpired}: true, {StateStopping, StateFailed}: true,
	}
	for _, from := range AllLeaseStates() {
		for _, to := range AllLeaseStates() {
			if got := CanTransition(from, to); got != legal[[2]LeaseState{from, to}] {
				t.Errorf("CanTransition(%s,%s) = %v", from, to, got)
			}
		}
		if from.Terminal() {
			for _, to := range AllLeaseStates() {
				if CanTransition(from, to) {
					t.Errorf("terminal %s -> %s allowed", from, to)
				}
			}
		}
	}
}

func TestPA08_A03_ProfilesFixedAndSafe(t *testing.T) {
	ps := testProfiles()
	if len(ps) != 3 {
		t.Fatalf("fixed profiles = %d, want 3", len(ps))
	}
	for _, p := range ps {
		if err := p.Validate(); err != nil {
			t.Errorf("%s invalid: %v", p.ID, err)
		}
		if p.Domain == DomainAuth {
			t.Errorf("auth profile %s present in G0", p.ID)
		}
		if p.Domain == DomainCode && p.Network != NetworkNone {
			t.Errorf("code profile %s online", p.ID)
		}
	}
	if len(FixedProfiles(nil)) != 0 {
		t.Fatal("profiles without pinned template digest returned")
	}
	bad := ps[0]
	bad.Network = NetworkEgressGetHead
	if bad.Validate() == nil {
		t.Error("online code profile accepted")
	}
	auth := Profile{ID: "auth_browser", Revision: 1, Domain: DomainAuth, Network: NetworkEgressGetHead, Template: "base",
		TemplateDigest: testDigest, Quota: DefaultQuota, Enabled: true}
	if auth.Validate() == nil {
		t.Error("enabled auth profile accepted")
	}
	auth.Enabled = false
	if auth.Validate() != nil {
		t.Error("disabled auth profile rejected")
	}
}

func TestPA08_A03_QuotaOnlyNarrows(t *testing.T) {
	h := newHarness(t)
	r := h.req(ProfileOfflineCode)
	for name, mut := range map[string]func(*Quota){
		"cpu": func(q *Quota) { q.CPUMillis++ }, "mem": func(q *Quota) { q.MemoryBytes++ },
		"pids": func(q *Quota) { q.PIDs++ }, "disk": func(q *Quota) { q.DiskBytes++ },
		"out": func(q *Quota) { q.OutputBytes++ }, "wall": func(q *Quota) { q.WallSeconds++ },
	} {
		rr := r
		mut(&rr.Quota)
		_, err := h.sup.Acquire(context.Background(), rr)
		if c := contracts.CodeOf(err); c != contracts.CodeForbidden && c != contracts.CodeInvalid {
			t.Errorf("%s widened quota: %v", name, err)
		}
	}
	small := r
	small.Quota = Quota{CPUMillis: 100, MemoryBytes: 64 << 20, PIDs: 16, DiskBytes: 8 << 20, OutputBytes: 4096, WallSeconds: 5}
	l, err := h.sup.Acquire(context.Background(), small)
	if err != nil || l.Quota != small.Quota {
		t.Fatalf("narrowed acquire: %v %+v", err, l.Quota)
	}
	if got := h.rt.started[len(h.rt.started)-1].Quota; got != small.Quota {
		t.Fatalf("runtime got quota %+v", got)
	}
}

func TestPA08_A03_RequestRejections(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	r := h.req("no_such_profile")
	_, err := h.sup.Acquire(ctx, r)
	wantCode(t, err, contracts.CodeNotFound, "unknown profile")
	r = h.req(ProfileOfflineCode)
	acct := contracts.NewV7()
	r.AccountID = &acct
	_, err = h.sup.Acquire(ctx, r)
	wantCode(t, err, contracts.CodeForbidden, "account credentials in code domain")
	r = h.req(ProfileOfflineCode)
	r.TTL = DefaultTTL + time.Second
	_, err = h.sup.Acquire(ctx, r)
	wantCode(t, err, contracts.CodeInvalid, "ttl above max")
	r = h.req(ProfileOfflineCode)
	r.OwnerID = contracts.UUID{}
	_, err = h.sup.Acquire(ctx, r)
	wantCode(t, err, contracts.CodeInvalid, "zero owner")
	if len(h.rt.started) != 0 {
		t.Fatal("rejected requests started a sandbox")
	}
	for i := 0; i < 3; i++ {
		h.acquire(ProfileOfflineCode)
	}
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeConflict, "capacity")
}

func TestPA08_A03_StaleFenceDenied(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	r := h.req(ProfileOfflineCode)
	r.Fence.HaltGeneration = 0 // current is 1
	_, err := h.sup.Acquire(ctx, r)
	wantCode(t, err, contracts.CodeConflict, "stale presented fence")

	h.fence.set(true, 0, 2)
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeHalted, "halted")

	h.fence.set(false, 0, 2)
	h.fence.fail(errors.New("fence read failed"))
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "fence unavailable")
	h.fence.fail(nil)

	h.store.stale = true // DB fence moved between check and insert
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeConflict, "db fence stale at insert")
	h.store.stale = false
	if len(h.rt.started) != 0 {
		t.Fatal("sandbox started despite stale/halted/unknown fence")
	}

	// Local witness: once fence (0,2) was observed, a DB reporting (0,1)
	// (restore rollback) denies even a request matching the DB.
	h.acquire(ProfileOfflineCode)
	h.fence.set(false, 0, 1)
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "db fence below local witness")
}

func TestPA08_A03_StaleFenceOnHeartbeatKills(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	h.fence.set(false, 0, 2) // halt+resume happened: lease fence now stale
	_, err := h.sup.Renew(ctx, l.ID, l.Fence)
	wantCode(t, err, contracts.CodeConflict, "renew with stale lease fence")
	if h.rt.isAlive(l.Instance) {
		t.Fatal("stale-fence sandbox still running")
	}
	st, _ := h.sup.Status(ctx, l.ID)
	if st.Lease.State != StateFailed || st.Alive {
		t.Fatalf("status = %+v", st)
	}

	l2 := h.acquire(ProfileOfflineCode)
	h.fence.set(true, 0, 3)
	_, err = h.sup.Renew(ctx, l2.ID, l2.Fence)
	wantCode(t, err, contracts.CodeHalted, "renew while halted")
	if h.rt.isAlive(l2.Instance) {
		t.Fatal("halted sandbox still running")
	}

	h.fence.set(false, 0, 3)
	l3 := h.acquire(ProfileOfflineCode)
	bad := l3.Fence
	bad.RestoreEpoch++
	_, err = h.sup.Renew(ctx, l3.ID, bad)
	wantCode(t, err, contracts.CodeConflict, "renew presenting a different fence")
	if h.rt.isAlive(l3.Instance) {
		t.Fatal("sandbox with mismatched presented fence still running")
	}
}

func TestPA08_A05_LocalTTLStopsOrphanWithoutDB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	// Broker/worker/API die: no more heartbeats. DB and fence reader die too.
	h.store.setDown(true)
	h.fence.fail(errors.New("db unreachable"))
	h.clock.Advance(l.TTL - time.Second)
	h.sup.Reap(ctx)
	if !h.rt.isAlive(l.Instance) {
		t.Fatal("killed before TTL")
	}
	h.clock.Advance(2 * time.Second)
	h.sup.Reap(ctx)
	if h.rt.isAlive(l.Instance) {
		t.Fatal("orphan survived TTL during DB outage")
	}
	st, _ := h.sup.Status(ctx, l.ID)
	if st.Lease.State != StateExpired {
		t.Fatalf("state = %s, want expired", st.Lease.State)
	}
	// The journal (local witness) recorded it even though the DB was down.
	j, err := NewJournal(h.journal).Load(false)
	if err != nil || j.Leases[l.ID.String()].Lease.State != StateExpired {
		t.Fatalf("journal state: %v %+v", err, j.Leases[l.ID.String()])
	}
	if h.store.row(l.ID).State != StateActive {
		t.Fatal("fake DB unexpectedly updated during outage")
	}
	// DB recovers: the mirror catches up on the next reap.
	h.store.setDown(false)
	h.sup.Reap(ctx)
	if got := h.store.row(l.ID); got.State != StateExpired || got.Generation != st.Lease.Generation {
		t.Fatalf("DB mirror after recovery = %s gen %d", got.State, got.Generation)
	}
}

func TestPA08_A05_HeartbeatExtendsUntilDeadline(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	for i := 0; i < 20; i++ {
		h.clock.Advance(DefaultHeartbeat)
		nl, err := h.sup.Renew(ctx, l.ID, l.Fence)
		if err != nil {
			t.Fatalf("renew %d: %v", i, err)
		}
		if nl.Generation <= l.Generation || nl.ExpiresAt.After(nl.Deadline) {
			t.Fatalf("renew %d: gen %d->%d exp %v deadline %v", i, l.Generation, nl.Generation, nl.ExpiresAt, nl.Deadline)
		}
		l = nl
		h.sup.Reap(ctx)
		if !h.rt.isAlive(l.Instance) {
			t.Fatalf("heartbeating lease killed at renew %d", i)
		}
	}
	// Heartbeats cannot extend beyond the bounded wall deadline.
	for h.clock.Now().Before(l.Deadline) {
		h.clock.Advance(DefaultHeartbeat)
		if nl, err := h.sup.Renew(ctx, l.ID, l.Fence); err == nil {
			l = nl
		}
		h.sup.Reap(ctx)
	}
	if h.rt.isAlive(l.Instance) {
		t.Fatal("lease survived its hard deadline")
	}
	if h.store.row(l.ID).State != StateExpired {
		t.Fatalf("db state %s", h.store.row(l.ID).State)
	}
}

func TestPA08_A05_RenewDuringOutageNotExtended(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	h.fence.fail(errors.New("down"))
	h.clock.Advance(time.Minute)
	_, err := h.sup.Renew(ctx, l.ID, l.Fence)
	wantCode(t, err, contracts.CodeUnavailable, "renew with fence unavailable")
	h.fence.fail(nil)
	h.store.setDown(true)
	_, err = h.sup.Renew(ctx, l.ID, l.Fence)
	wantCode(t, err, contracts.CodeUnavailable, "renew with DB down")
	h.clock.Advance(l.TTL - time.Minute)
	h.sup.Reap(ctx)
	if h.rt.isAlive(l.Instance) {
		t.Fatal("lease extended during outage")
	}
	_, err = h.sup.Renew(ctx, l.ID, l.Fence)
	wantCode(t, err, contracts.CodeExpired, "renew after expiry")
}

func TestPA08_A05_NoNewLeaseOnDBFailure(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.store.setDown(true)
	_, err := h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "acquire with DB down")
	if len(h.rt.started) != 0 {
		t.Fatal("sandbox started without DB record")
	}
	h.store.setDown(false)
	h.store.failAct = true
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "acquire with DB failing at activation")
	if len(h.rt.started) != 1 || h.rt.isAlive(h.rt.started[0].Instance) {
		t.Fatal("sandbox left running after activation could not be recorded")
	}
}

func TestPA08_A05_RestartReconciles(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	keep := h.acquire(ProfileOfflineCode)
	expire := h.acquire(ProfileOfflineCode)
	// Simulate supervisor crash: new instance over the same journal.
	h.sup.Close()
	unowned := InstancePrefix + contracts.NewV7().String()
	h.rt.alive[unowned] = true
	h.rt.alive["unmanaged-container"] = true
	// Lease "expire" has a shorter remaining TTL in the journal.
	j := NewJournal(h.journal)
	st, err := j.Load(false)
	if err != nil {
		t.Fatal(err)
	}
	jl := st.Leases[expire.ID.String()]
	jl.Lease.ExpiresAt = h.clock.Now().Add(time.Second)
	st.Leases[expire.ID.String()] = jl
	if err := j.Save(st); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(2 * time.Second)
	h.sup = h.open(false)
	if h.rt.isAlive(unowned) {
		t.Error("unowned managed instance not garbage collected")
	}
	if !h.rt.isAlive("unmanaged-container") {
		t.Error("unmanaged instance touched by GC")
	}
	if h.rt.isAlive(expire.Instance) {
		t.Error("expired lease survived restart")
	}
	if !h.rt.isAlive(keep.Instance) {
		t.Error("live, current-fence lease killed at restart")
	}
	// Restart while the fence is unavailable kills everything (fail closed).
	h.sup.Close()
	h.fence.fail(errors.New("down"))
	h.sup = h.open(false)
	if h.rt.isAlive(keep.Instance) {
		t.Error("lease kept although fence unavailable at restart")
	}
	_ = ctx
}

func TestPA08_JournalFailsClosed(t *testing.T) {
	dir := t.TempDir()
	j := NewJournal(dir + "/journal.json")
	if _, err := j.Load(false); !errors.Is(err, ErrJournalMissing) {
		t.Fatalf("missing journal = %v, want ErrJournalMissing", err)
	}
	if err := os.WriteFile(dir+"/journal.json", []byte(`{"version":1,"max_fence":{"restore_epoch":-1,"halt_generation":0},"leases":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Load(false); !errors.Is(err, ErrJournalCorrupt) {
		t.Fatalf("corrupt journal = %v", err)
	}
	if err := os.WriteFile(dir+"/journal.json", []byte(`{"version":1,"max_fence":{"restore_epoch":0,"halt_generation":0},"leases":{},"extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Load(false); !errors.Is(err, ErrJournalCorrupt) {
		t.Fatalf("unknown journal field = %v", err)
	}
	st := JournalState{MaxFence: contracts.Fence{RestoreEpoch: 2, HaltGeneration: 5}, Leases: map[string]JournalLease{}}
	if err := j.Save(st); err != nil {
		t.Fatal(err)
	}
	got, err := j.Load(false)
	if err != nil || got.MaxFence != st.MaxFence {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	fi, _ := os.Stat(dir + "/journal.json")
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode %v", fi.Mode().Perm())
	}
}

func TestPA08_StopUnconfirmedBlocksNewLeases(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	h.rt.stopErr = errors.New("still running")
	err := h.sup.Stop(ctx, l.ID)
	wantCode(t, err, contracts.CodeUnavailable, "unconfirmed stop")
	st, _ := h.sup.Status(ctx, l.ID)
	if st.Lease.State != StateFailed || h.sup.Blocked() == "" {
		t.Fatalf("state %s blocked %q", st.Lease.State, h.sup.Blocked())
	}
	h.rt.stopErr = nil
	_, err = h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "acquire while blocked")
}

func TestPA08_A05_HaltStopsAllWithoutDB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	a, b := h.acquire(ProfileOfflineCode), h.acquire(ProfilePublicResearch)
	h.store.setDown(true)
	if err := h.sup.Halt(ctx, contracts.Fence{RestoreEpoch: 0, HaltGeneration: 2}); err != nil {
		t.Fatal(err)
	}
	if h.rt.isAlive(a.Instance) || h.rt.isAlive(b.Instance) {
		t.Fatal("halt left sandboxes running")
	}
	if len(h.net.attached) != 0 {
		t.Fatal("halt left egress attachments")
	}
	h.store.setDown(false)
	// DB still at generation 1 (< halt witness 2): no new lease.
	_, err := h.sup.Acquire(ctx, h.req(ProfileOfflineCode))
	wantCode(t, err, contracts.CodeUnavailable, "acquire below halt witness")
	h.fence.set(false, 0, 2)
	h.acquire(ProfileOfflineCode)
}

func TestPA08_ExecChecks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	for _, cwd := range []string{"/", "/etc", "/work/../etc", "work", "/workx", "/work/"} {
		_, err := h.sup.Exec(ctx, l.ID, l.Fence, ExecRequest{Argv: []string{"/bin/true"}, Cwd: cwd})
		wantCode(t, err, contracts.CodeInvalid, "cwd "+cwd)
	}
	_, err := h.sup.Exec(ctx, l.ID, l.Fence, ExecRequest{Argv: nil})
	wantCode(t, err, contracts.CodeInvalid, "empty argv")
	_, err = h.sup.Exec(ctx, l.ID, contracts.Fence{HaltGeneration: 9}, ExecRequest{Argv: []string{"/bin/true"}})
	wantCode(t, err, contracts.CodeConflict, "exec stale fence")
	h.rt.execRes = ExecResult{TimedOut: true, ExitCode: -1}
	res, err := h.sup.ExecAndEnforce(ctx, l.ID, l.Fence, ExecRequest{Argv: []string{"/bin/sleep", "100"}, Timeout: 20 * time.Millisecond})
	if err != nil || !res.TimedOut {
		t.Fatalf("timed out exec: %v %+v", err, res)
	}
	if h.rt.isAlive(l.Instance) {
		t.Fatal("sandbox kept running after exec wall timeout")
	}
	_, err = h.sup.Exec(ctx, l.ID, l.Fence, ExecRequest{Argv: []string{"/bin/true"}})
	wantCode(t, err, contracts.CodeExpired, "exec on terminated lease")
}

func TestPA08_A02_ResearchGetsIsolatedNetworkCodeNever(t *testing.T) {
	h := newHarness(t)
	code := h.acquire(ProfileOfflineCode)
	research := h.acquire(ProfilePublicResearch)
	render := h.acquire(ProfileOfflineRender)
	for _, spec := range h.rt.started {
		switch spec.Instance {
		case code.Instance, render.Instance:
			if spec.Net != nil {
				t.Errorf("%s got a network attachment", spec.Profile.ID)
			}
		case research.Instance:
			if spec.Net == nil || !strings.HasPrefix(spec.Net.ProxyURL, "http://") {
				t.Errorf("research spec net = %+v", spec.Net)
			}
		}
	}
	if err := h.sup.Stop(context.Background(), research.ID); err != nil {
		t.Fatal(err)
	}
	if len(h.net.attached) != 0 {
		t.Fatal("network attachment survived stop")
	}
}

func TestPA08_StopDuringOutageMirrorsLegalTransitions(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	l := h.acquire(ProfileOfflineCode)
	h.store.setDown(true)
	if err := h.sup.Stop(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	h.store.setDown(false)
	h.sup.Reap(ctx)
	if got := h.store.row(l.ID); got.State != StateStopped {
		t.Fatalf("db state after sync = %s, want stopped (via stopping)", got.State)
	}
	evs := strings.Join(h.store.events, ",")
	if !strings.Contains(evs, "stopping:sync") || !strings.Contains(evs, "stopped:") {
		t.Fatalf("events = %s", evs)
	}
}

func TestPA08_A04_DeathEvidenceRecorded(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	cases := []struct {
		ev     map[string]string
		reason string
	}{
		{map[string]string{"pids.events": "max 3,", "pids.peak": "64,", "memory.events": "low 0,high 0,max 0,oom 0,oom_kill 0,"}, "instance_died_pids_limit"},
		{map[string]string{"pids.events": "max 0,", "memory.events": "low 0,high 0,max 12,oom 1,oom_kill 1,"}, "instance_died_oom"},
		{map[string]string{"pids.events": "max 0,"}, "instance_died"},
	}
	for _, c := range cases {
		l := h.acquire(ProfileOfflineCode)
		h.rt.die(l.Instance, c.ev)
		h.sup.Reap(ctx)
		st, err := h.sup.Status(ctx, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		if st.Lease.State != StateFailed || st.Reason != c.reason {
			t.Errorf("died with %v: state %s reason %s, want failed/%s", c.ev, st.Lease.State, st.Reason, c.reason)
		}
		if EvidenceCounter(st.Evidence, "pids.events", "max") != EvidenceCounter(c.ev, "pids.events", "max") {
			t.Errorf("evidence not recorded: %v", st.Evidence)
		}
		if !strings.Contains(strings.Join(h.store.events, ","), "failed:"+c.reason) {
			t.Errorf("DB event reason missing %s: %v", c.reason, h.store.events)
		}
		j, _ := NewJournal(h.journal).Load(false)
		if j.Leases[l.ID.String()].Evidence["pids.events"] != c.ev["pids.events"] {
			t.Errorf("journal evidence %v", j.Leases[l.ID.String()].Evidence)
		}
	}
	if n, err := EvidenceValue(map[string]string{"pids.peak": "64,"}, "pids.peak"); err != nil || n != 64 {
		t.Errorf("EvidenceValue = %d %v", n, err)
	}
	if EvidenceCounter(nil, "pids.events", "max") != -1 {
		t.Error("missing evidence not -1")
	}
}
