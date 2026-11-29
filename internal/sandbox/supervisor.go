package sandbox

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// InstancePrefix is the fixed name prefix of every managed sandbox
// instance; garbage collection only ever touches instances with it.
const InstancePrefix = "pa-sbx-"

// InstanceSpec is what the supervisor hands the runtime. Every field is
// derived from the fixed profile and supervisor-owned paths; nothing comes
// from the caller except the narrowed quota.
type InstanceSpec struct {
	Instance string
	Profile  Profile
	Quota    Quota
	Scratch  string         // host path of the per-lease scratch workspace
	Net      *NetAttachment // nil for NetworkNone
}

// NetAttachment is the per-lease network namespace of an egress profile.
type NetAttachment struct {
	NetNSPath string // e.g. /var/run/netns/pa-xxxxxxxx
	ProxyURL  string // the only reachable endpoint, http://<host-side-ip>:<port>
}

// Runtime runs fixed-template sandboxes (runsc in production).
type Runtime interface {
	// Start creates and starts the instance and returns once it runs.
	Start(ctx context.Context, spec InstanceSpec) error
	// Stop kills the instance and waits for termination; an error means
	// termination could not be confirmed. Stopping an instance that does
	// not exist (never started or already gone) succeeds.
	Stop(ctx context.Context, instance string) error
	// Alive reports whether the instance is running.
	Alive(ctx context.Context, instance string) (bool, error)
	// List returns managed instance names (InstancePrefix only).
	List(ctx context.Context) ([]string, error)
	// Exec runs req inside the instance with quota limits.
	Exec(ctx context.Context, instance string, q Quota, req ExecRequest) (ExecResult, error)
}

// EvidenceReader is optionally implemented by a Runtime: it returns the
// resource counters of an instance (cgroup pids/memory/cpu) so the reason
// a sandbox died is recorded before teardown removes them.
type EvidenceReader interface {
	Evidence(instance string) map[string]string
}

// LeaseStore mirrors leases to PostgreSQL (sandbox_leases/sandbox_events).
type LeaseStore interface {
	// RegisterProfile records a fixed profile revision (idempotent).
	RegisterProfile(ctx context.Context, p Profile) error
	// Insert records a provisioning lease only if the DB system fence equals
	// l.Fence and the system is not halted (else ErrStaleFence).
	Insert(ctx context.Context, l SandboxLease) error
	// Update CAS-updates the mutable lease fields from dbGeneration to
	// l.Generation and appends an event.
	Update(ctx context.Context, l SandboxLease, dbGeneration int64, event, reason string) error
}

// Scratch provides per-lease size-capped scratch workspaces.
type Scratch interface {
	Create(ctx context.Context, lease contracts.UUID, sizeBytes int64) (string, error)
	Destroy(ctx context.Context, lease contracts.UUID) error
	Path(lease contracts.UUID) (string, error)
}

// Network attaches egress-profile leases to their isolated namespace.
type Network interface {
	Attach(ctx context.Context, lease contracts.UUID) (NetAttachment, error)
	Detach(ctx context.Context, lease contracts.UUID) error
}

// Config holds supervisor timing and limits.
type Config struct {
	MaxTTL       time.Duration // upper bound of a requested TTL (default 5m)
	MaxLifetime  time.Duration // bounded wall deadline per lease (default 30m)
	ReapInterval time.Duration // local TTL check period (default 1s)
	MaxActive    int           // concurrent non-terminal leases (default 4)
	Clock        func() time.Time
}

// Deps are the supervisor's collaborators.
type Deps struct {
	Journal  *Journal
	Fence    contracts.FenceReader
	Store    LeaseStore
	Runtime  Runtime
	Scratch  Scratch
	Network  Network // required only if an egress profile is configured
	Profiles []Profile
	// InitJournal permits creating a new journal (first install only).
	InitJournal bool
	// Log receives safe event lines (no payloads); optional.
	Log func(event, leaseID, reason string)
}

// Supervisor implements the PA-08 supervisor contract.
type Supervisor struct {
	cfg  Config
	deps Deps

	mu       sync.Mutex
	st       JournalState
	profiles map[string]Profile

	stopReap chan struct{}
	reapDone chan struct{}
}

// ErrConfig is returned for an unusable supervisor configuration.
var ErrConfig = errors.New("sandbox: invalid supervisor configuration")

// New loads the journal and validates the configuration. Call Start to
// reconcile and start the local TTL reaper.
func New(cfg Config, deps Deps) (*Supervisor, error) {
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = DefaultTTL
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = DefaultMaxLifetime
	}
	if cfg.ReapInterval <= 0 {
		cfg.ReapInterval = time.Second
	}
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = 4
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if deps.Journal == nil || deps.Fence == nil || deps.Store == nil || deps.Runtime == nil || deps.Scratch == nil {
		return nil, ErrConfig
	}
	s := &Supervisor{cfg: cfg, deps: deps, profiles: map[string]Profile{}}
	for _, p := range deps.Profiles {
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if p.Network == NetworkEgressGetHead && deps.Network == nil {
			return nil, ErrConfig
		}
		if _, dup := s.profiles[p.ID]; dup {
			return nil, ErrConfig
		}
		s.profiles[p.ID] = p
	}
	st, err := deps.Journal.Load(deps.InitJournal)
	if err != nil {
		return nil, err
	}
	s.st = st
	if deps.InitJournal {
		if err := deps.Journal.Save(s.st); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Supervisor) log(event string, id contracts.UUID, reason string) {
	if s.deps.Log != nil {
		s.deps.Log(event, id.String(), reason)
	}
}

// Start registers profiles (best-effort), reconciles the runtime with the
// journal and starts the reaper. Reconciliation kills unowned managed
// instances and every lease that is expired, lost, half-provisioned or
// whose fence cannot be confirmed current.
func (s *Supervisor) Start(ctx context.Context) error {
	for _, p := range s.profiles {
		_ = s.deps.Store.RegisterProfile(ctx, p) // retried on acquire; DB may be down at boot
	}
	if err := s.reconcile(ctx); err != nil {
		return err
	}
	s.stopReap = make(chan struct{})
	s.reapDone = make(chan struct{})
	go s.reapLoop()
	return nil
}

// Close stops the reaper. It does not stop sandboxes: they remain bounded
// by their TTL only while a supervisor runs, so production runs the
// supervisor under systemd with the runtime attached (sandboxes die with
// it) and reconciles on restart.
func (s *Supervisor) Close() {
	if s.stopReap != nil {
		close(s.stopReap)
		<-s.reapDone
		s.stopReap = nil
	}
}

func (s *Supervisor) reconcile(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	owned := map[string]bool{}
	for _, jl := range s.st.Leases {
		if !jl.Lease.State.Terminal() {
			owned[jl.Lease.Instance] = true
		}
	}
	names, err := s.deps.Runtime.List(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		if !strings.HasPrefix(n, InstancePrefix) {
			continue // never touch unmanaged instances
		}
		if !owned[n] {
			if err := s.deps.Runtime.Stop(ctx, n); err != nil {
				s.st.Blocked = "unowned_instance_stop_failed"
			}
		}
	}
	cur, ferr := s.deps.Fence.Current(ctx)
	now := s.cfg.Clock()
	for _, id := range s.sortedLeaseIDs() {
		jl := s.st.Leases[id]
		l := jl.Lease
		if l.State.Terminal() {
			continue
		}
		var reason string
		switch {
		case l.State == StateProvisioning:
			reason = "reconcile_incomplete_provisioning"
		case l.ExpiredAt(now):
			reason = "reconcile_expired"
		case ferr != nil || cur.Validate() != nil:
			reason = "reconcile_fence_unavailable"
		case cur.Halted || l.Fence.StaleAgainst(cur.Fence()):
			reason = "reconcile_stale_fence"
		default:
			alive, aerr := s.deps.Runtime.Alive(ctx, l.Instance)
			if aerr != nil || !alive {
				reason = "reconcile_instance_lost"
			}
		}
		if reason == "" {
			continue
		}
		target := StateFailed
		if reason == "reconcile_expired" {
			target = StateExpired
		}
		s.terminateLocked(ctx, id, target, reason)
	}
	return s.deps.Journal.Save(s.st)
}

func (s *Supervisor) sortedLeaseIDs() []string {
	ids := make([]string, 0, len(s.st.Leases))
	for id := range s.st.Leases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (s *Supervisor) reapLoop() {
	defer close(s.reapDone)
	t := time.NewTicker(s.cfg.ReapInterval)
	defer t.Stop()
	for {
		select {
		case <-s.stopReap:
			return
		case <-t.C:
			s.Reap(context.Background())
		}
	}
}

// Reap enforces the local hard TTL and deadline once: every non-terminal
// lease past expires_at or deadline is stopped and marked expired. It uses
// only the local journal and runtime (no DB, no fence reader), so it works
// during DB/API/broker outages. It also retries lagging DB mirror updates.
func (s *Supervisor) Reap(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock()
	changed := false
	for _, id := range s.sortedLeaseIDs() {
		jl := s.st.Leases[id]
		if jl.Lease.State.Terminal() {
			continue
		}
		if !jl.Lease.ExpiredAt(now) {
			// Local liveness (runtime state only, no DB): a sandbox that died
			// (e.g. OOM-killed) is failed so it is never reported active.
			if jl.Lease.State == StateActive {
				if alive, err := s.deps.Runtime.Alive(ctx, jl.Lease.Instance); err == nil && !alive {
					s.terminateLocked(ctx, id, StateFailed, "instance_died")
					changed = true
				}
			}
			continue
		}
		reason := "ttl_expired"
		if !now.Before(jl.Lease.Deadline) {
			reason = "deadline_reached"
		}
		s.terminateLocked(ctx, id, StateExpired, reason)
		changed = true
	}
	if changed {
		_ = s.deps.Journal.Save(s.st) // a failed save is retried next tick; the kill already happened
	}
	s.syncLocked(ctx)
}

// syncLocked retries DB mirror updates for leases whose DB copy lags. If
// the DB missed an intermediate "stopping" (e.g. stopped during an outage)
// it is mirrored first so the DB transition guard holds.
func (s *Supervisor) syncLocked(ctx context.Context) {
	changed := false
	for _, id := range s.sortedLeaseIDs() {
		jl := s.st.Leases[id]
		if jl.DBGeneration == 0 || jl.DBGeneration >= jl.Lease.Generation {
			continue
		}
		cur := jl.Lease
		if jl.DBState != cur.State && !CanTransition(jl.DBState, cur.State) &&
			CanTransition(jl.DBState, StateStopping) && CanTransition(StateStopping, cur.State) &&
			cur.Generation-1 > jl.DBGeneration {
			mid := cur
			mid.State, mid.Generation = StateStopping, cur.Generation-1
			if err := s.deps.Store.Update(ctx, mid, jl.DBGeneration, string(StateStopping), "sync"); err != nil {
				continue
			}
			jl.DBGeneration, jl.DBState = mid.Generation, StateStopping
			s.st.Leases[id] = jl
			changed = true
		}
		if err := s.deps.Store.Update(ctx, cur, jl.DBGeneration, string(cur.State), reasonOr(jl.Reason)); err == nil {
			jl.DBGeneration, jl.DBState = cur.Generation, cur.State
			s.st.Leases[id] = jl
			changed = true
		}
	}
	if changed {
		_ = s.deps.Journal.Save(s.st)
	}
}

func reasonOr(r string) string {
	if r == "" {
		return "sync"
	}
	return r
}

// terminateLocked stops the instance and moves the lease to target (or
// failed + Blocked if termination cannot be confirmed). A stop of a live
// lease passes through "stopping" (recorded before the kill). It updates
// the journal state in memory; the caller saves. DB mirroring is
// best-effort and retried by Reap.
func (s *Supervisor) terminateLocked(ctx context.Context, id string, target LeaseState, reason string) {
	if er, ok := s.deps.Runtime.(EvidenceReader); ok {
		if ev := er.Evidence(s.st.Leases[id].Lease.Instance); ev != nil {
			jl := s.st.Leases[id]
			jl.Evidence = ev
			s.st.Leases[id] = jl
			if reason == "instance_died" {
				reason = deathReason(ev)
			}
		}
	}
	if target == StateStopped && CanTransition(s.st.Leases[id].Lease.State, StateStopping) {
		s.transitionLocked(ctx, id, StateStopping, reason)
	}
	l := s.st.Leases[id].Lease
	if err := s.deps.Runtime.Stop(ctx, l.Instance); err != nil {
		target, reason = StateFailed, "stop_unconfirmed"
		s.st.Blocked = "stop_unconfirmed"
	}
	if l.Domain == DomainResearch && s.deps.Network != nil {
		_ = s.deps.Network.Detach(ctx, l.ID)
	}
	_ = s.deps.Scratch.Destroy(ctx, l.ID)
	if !CanTransition(l.State, target) {
		target = StateFailed
	}
	s.transitionLocked(ctx, id, target, reason)
}

// transitionLocked records one state change in memory and mirrors it.
func (s *Supervisor) transitionLocked(ctx context.Context, id string, target LeaseState, reason string) {
	jl := s.st.Leases[id]
	l := jl.Lease
	l.State = target
	l.Generation++
	jl.Lease, jl.Reason = l, reason
	s.st.Leases[id] = jl
	s.log(string(target), l.ID, reason)
	if jl.DBGeneration > 0 && jl.DBGeneration == l.Generation-1 {
		if err := s.deps.Store.Update(ctx, l, jl.DBGeneration, string(target), reason); err == nil {
			jl.DBGeneration, jl.DBState = l.Generation, target
			s.st.Leases[id] = jl
		}
	}
}

func (s *Supervisor) activeCountLocked() int {
	n := 0
	for _, jl := range s.st.Leases {
		if !jl.Lease.State.Terminal() {
			n++
		}
	}
	return n
}

// checkFence reads the DB fence and compares it with the local witness.
func (s *Supervisor) checkFenceLocked(ctx context.Context, presented contracts.Fence) (contracts.SystemState, error) {
	cur, err := s.deps.Fence.Current(ctx)
	if err != nil || cur.Validate() != nil {
		return contracts.SystemState{}, errFenceUnknown
	}
	if fenceBelow(cur.Fence(), s.st.MaxFence) {
		// DB fence regressed below the local witness: restore rollback or
		// tampering. Deny while the disagreement persists (fail halted).
		return contracts.SystemState{}, errFenceUnknown
	}
	if cur.Halted {
		return cur, errHalted
	}
	if presented.StaleAgainst(cur.Fence()) {
		return cur, errStaleFence
	}
	return cur, nil
}

// Acquire creates a new lease for a fixed profile. Order: validate, check
// fence (DB + local witness), journal provisioning, DB insert bound to the
// DB fence, create scratch/network, start runtime, mark active in DB and
// journal. Any failure before "active" tears down and fails closed.
func (s *Supervisor) Acquire(ctx context.Context, req AcquireRequest) (SandboxLease, error) {
	if err := req.Validate(); err != nil {
		return SandboxLease{}, errInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Blocked != "" {
		return SandboxLease{}, errBlocked
	}
	p, ok := s.profiles[req.ProfileID]
	if !ok {
		return SandboxLease{}, errUnknownProfile
	}
	if !p.Enabled || p.Domain == DomainAuth {
		return SandboxLease{}, errProfileDisabled
	}
	if req.AccountID != nil {
		return SandboxLease{}, errCredentials // INV-02: no credentials in research/code
	}
	if !req.Quota.Within(p.Quota) {
		return SandboxLease{}, errQuota
	}
	if req.TTL > s.cfg.MaxTTL {
		return SandboxLease{}, errInvalid
	}
	if s.activeCountLocked() >= s.cfg.MaxActive {
		return SandboxLease{}, errCapacity
	}
	cur, err := s.checkFenceLocked(ctx, req.Fence)
	if err != nil {
		return SandboxLease{}, err
	}
	s.st.MaxFence = maxFence(s.st.MaxFence, cur.Fence())

	now := s.cfg.Clock()
	id := contracts.NewV7()
	l := SandboxLease{
		ID: id, OwnerID: req.OwnerID, RunID: req.RunID, ProfileID: p.ID, ProfileRevision: p.Revision,
		Domain: p.Domain, TemplateDigest: p.TemplateDigest, Instance: InstancePrefix + id.String(),
		State: StateProvisioning, Quota: req.Quota, TTL: req.TTL, ExpiresAt: now.Add(req.TTL),
		Deadline: now.Add(s.cfg.MaxLifetime), Fence: cur.Fence(), Generation: 1, LastHeartbeat: now,
	}
	if l.ExpiresAt.After(l.Deadline) {
		l.ExpiresAt = l.Deadline
	}
	l.Endpoint = l.Instance
	key := id.String()
	s.st.Leases[key] = JournalLease{Lease: l}
	if err := s.deps.Journal.Save(s.st); err != nil {
		delete(s.st.Leases, key)
		return SandboxLease{}, errBlocked
	}
	fail := func(reason string, out error) (SandboxLease, error) {
		s.terminateLocked(ctx, key, StateFailed, reason)
		_ = s.deps.Journal.Save(s.st)
		return SandboxLease{}, out
	}
	_ = s.deps.Store.RegisterProfile(ctx, p)
	if err := s.deps.Store.Insert(ctx, l); err != nil {
		if errors.Is(err, ErrStaleFence) {
			return fail("db_fence_stale", errStaleFence)
		}
		return fail("db_unavailable", errStoreDown)
	}
	jl := s.st.Leases[key]
	jl.DBGeneration, jl.DBState = l.Generation, StateProvisioning
	s.st.Leases[key] = jl

	scratch, err := s.deps.Scratch.Create(ctx, id, req.Quota.DiskBytes)
	if err != nil {
		return fail("scratch_failed", errRuntime)
	}
	spec := InstanceSpec{Instance: l.Instance, Profile: p, Quota: req.Quota, Scratch: scratch}
	if p.Network == NetworkEgressGetHead {
		na, err := s.deps.Network.Attach(ctx, id)
		if err != nil {
			return fail("network_attach_failed", errRuntime)
		}
		spec.Net = &na
	}
	if err := s.deps.Runtime.Start(ctx, spec); err != nil {
		return fail("runtime_start_failed", errRuntime)
	}
	prevGen := l.Generation
	l.State = StateActive
	l.Generation++
	if err := s.deps.Store.Update(ctx, l, prevGen, string(StateActive), "started"); err != nil {
		// No active lease without a DB record of it (no new lease on DB failure).
		jl := s.st.Leases[key]
		jl.Lease = l
		s.st.Leases[key] = jl
		return fail("db_unavailable", errStoreDown)
	}
	s.st.Leases[key] = JournalLease{Lease: l, DBGeneration: l.Generation, DBState: StateActive, Reason: "started"}
	if err := s.deps.Journal.Save(s.st); err != nil {
		return fail("journal_failed", errBlocked)
	}
	s.log("active", id, "started")
	return l, nil
}

// Renew is the heartbeat: it checks the presented fence against the lease
// and the current DB fence (stale or halted => the sandbox is killed) and
// extends expires_at by the lease TTL, never past the deadline. If the
// fence or the DB is unavailable the lease is not extended and will be
// stopped by the local TTL.
func (s *Supervisor) Renew(ctx context.Context, id contracts.UUID, fence contracts.Fence) (SandboxLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := id.String()
	jl, ok := s.st.Leases[key]
	if !ok || id.Validate() != nil {
		return SandboxLease{}, errNotFound
	}
	l := jl.Lease
	now := s.cfg.Clock()
	if l.State != StateActive {
		return SandboxLease{}, errExpired
	}
	if l.ExpiredAt(now) {
		s.terminateLocked(ctx, key, StateExpired, "ttl_expired")
		_ = s.deps.Journal.Save(s.st)
		return SandboxLease{}, errExpired
	}
	if fence.Validate() != nil || fence.StaleAgainst(l.Fence) {
		s.terminateLocked(ctx, key, StateFailed, "stale_fence_presented")
		_ = s.deps.Journal.Save(s.st)
		return SandboxLease{}, errStaleFence
	}
	cur, err := s.checkFenceLocked(ctx, l.Fence)
	switch {
	case errors.Is(err, errHalted):
		s.terminateLocked(ctx, key, StateFailed, "halted")
		_ = s.deps.Journal.Save(s.st)
		return SandboxLease{}, errHalted
	case errors.Is(err, errStaleFence):
		s.terminateLocked(ctx, key, StateFailed, "stale_fence")
		_ = s.deps.Journal.Save(s.st)
		return SandboxLease{}, errStaleFence
	case err != nil:
		return SandboxLease{}, err // not extended; local TTL still applies
	}
	s.st.MaxFence = maxFence(s.st.MaxFence, cur.Fence())
	next := l
	next.ExpiresAt = now.Add(l.TTL)
	if next.ExpiresAt.After(l.Deadline) {
		next.ExpiresAt = l.Deadline
	}
	next.LastHeartbeat = now
	next.Generation++
	if err := s.deps.Store.Update(ctx, next, jl.DBGeneration, "renewed", "heartbeat"); err != nil {
		return SandboxLease{}, errStoreDown // not extended
	}
	nj := jl
	nj.Lease, nj.DBGeneration, nj.DBState, nj.Reason = next, next.Generation, StateActive, "heartbeat"
	s.st.Leases[key] = nj
	if err := s.deps.Journal.Save(s.st); err != nil {
		// Keep the old local expiry (earlier than the DB's): safe direction.
		s.st.Leases[key] = jl
		return SandboxLease{}, errBlocked
	}
	return next, nil
}

// Stop terminates the lease's sandbox and waits for termination. If it
// cannot be confirmed the lease is failed and new leases are blocked.
func (s *Supervisor) Stop(ctx context.Context, id contracts.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := id.String()
	jl, ok := s.st.Leases[key]
	if !ok {
		return errNotFound
	}
	if jl.Lease.State.Terminal() {
		return nil
	}
	s.terminateLocked(ctx, key, StateStopped, "stopped")
	if err := s.deps.Journal.Save(s.st); err != nil {
		return errBlocked
	}
	if s.st.Leases[key].Lease.State != StateStopped {
		return errRuntime
	}
	return nil
}

// Reset stops every non-terminal lease of a fixed profile (its scratch is
// destroyed with it). Template integrity is re-verified by the runtime on
// every start.
func (s *Supervisor) Reset(ctx context.Context, profileID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.profiles[profileID]; !ok {
		return errUnknownProfile
	}
	for _, id := range s.sortedLeaseIDs() {
		jl := s.st.Leases[id]
		if jl.Lease.ProfileID == profileID && !jl.Lease.State.Terminal() {
			s.terminateLocked(ctx, id, StateStopped, "reset")
		}
	}
	return s.deps.Journal.Save(s.st)
}

// Halt raises the local witness fence to fence and stops every sandbox. It
// needs neither the DB nor the broker. New leases require the DB fence to
// reach the halt fence and the system to be un-halted.
func (s *Supervisor) Halt(ctx context.Context, fence contracts.Fence) error {
	if fence.Validate() != nil {
		return errInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.MaxFence = maxFence(s.st.MaxFence, fence)
	for _, id := range s.sortedLeaseIDs() {
		if !s.st.Leases[id].Lease.State.Terminal() {
			s.terminateLocked(ctx, id, StateFailed, "halted")
		}
	}
	return s.deps.Journal.Save(s.st)
}

// Status returns the recorded lease and runtime liveness.
func (s *Supervisor) Status(ctx context.Context, id contracts.UUID) (SandboxStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jl, ok := s.st.Leases[id.String()]
	if !ok {
		return SandboxStatus{}, errNotFound
	}
	alive := false
	if !jl.Lease.State.Terminal() {
		a, err := s.deps.Runtime.Alive(ctx, jl.Lease.Instance)
		alive = err == nil && a
	}
	return SandboxStatus{Lease: jl.Lease, Alive: alive, Reason: jl.Reason, Evidence: jl.Evidence}, nil
}

// Exec runs req in an active lease after re-checking expiry and fence. The
// timeout is clamped to the quota wall time and the lease expiry.
func (s *Supervisor) Exec(ctx context.Context, id contracts.UUID, fence contracts.Fence, req ExecRequest) (ExecResult, error) {
	if err := req.Validate(); err != nil {
		return ExecResult{}, errInvalid
	}
	s.mu.Lock()
	jl, ok := s.st.Leases[id.String()]
	if !ok {
		s.mu.Unlock()
		return ExecResult{}, errNotFound
	}
	l := jl.Lease
	p := s.profiles[l.ProfileID]
	now := s.cfg.Clock()
	if l.State != StateActive || l.ExpiredAt(now) {
		s.mu.Unlock()
		return ExecResult{}, errExpired
	}
	if !p.ExecAllowed {
		s.mu.Unlock()
		return ExecResult{}, errExecDenied
	}
	if fence.StaleAgainst(l.Fence) {
		s.mu.Unlock()
		return ExecResult{}, errStaleFence
	}
	if _, err := s.checkFenceLocked(ctx, l.Fence); err != nil {
		s.mu.Unlock()
		return ExecResult{}, err
	}
	s.mu.Unlock()
	limit := time.Duration(l.Quota.WallSeconds) * time.Second
	if req.Timeout > 0 && req.Timeout < limit {
		limit = req.Timeout
	}
	if rem := l.ExpiresAt.Sub(now); rem < limit {
		limit = rem
	}
	if req.Cwd == "" {
		req.Cwd = WorkDir
	}
	req.Timeout = limit
	ectx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return s.deps.Runtime.Exec(ectx, l.Instance, l.Quota, req)
}

// Blocked returns the local block reason ("" if not blocked).
func (s *Supervisor) Blocked() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.Blocked
}
