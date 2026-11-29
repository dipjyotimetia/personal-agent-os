// Package policytest provides dependency-injected fakes for the PA-01 ports
// (Authorizer, GateVerifier, FenceReader, ArtifactResolver, PolicySource)
// and synthetic fixtures with two owners.
//
// TEST ONLY. Production packages must not import this package; the rule is
// enforced by internal/archtest. All data is synthetic. No fake can enable a
// permanently disabled gate, and every fake defaults to the safe state:
// authorizer denies, gates disabled, fence halted, artifacts unknown,
// policy unavailable.
package policytest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/policy"
)

// Synthetic fixture identities: two owners (contracts.md "test two
// synthetic owners"). Values are fixed RFC 9562 v4 UUIDs.
var (
	OwnerA   = contracts.MustParseUUID("0000000a-0000-4000-8000-00000000000a")
	OwnerB   = contracts.MustParseUUID("0000000b-0000-4000-8000-00000000000b")
	SubjectA = contracts.MustParseUUID("0000000a-0000-4000-8000-0000000000a1")
	SubjectB = contracts.MustParseUUID("0000000b-0000-4000-8000-0000000000b1")
	SessionA = contracts.MustParseUUID("0000000a-0000-4000-8000-0000000000a2")
	SessionB = contracts.MustParseUUID("0000000b-0000-4000-8000-0000000000b2")
)

// SyntheticAuth returns a valid owner AuthContext for OwnerA or OwnerB, as
// trusted middleware would produce it. It panics for any other owner.
func SyntheticAuth(owner contracts.UUID) contracts.AuthContext {
	subject, session := SubjectA, SessionA
	switch owner {
	case OwnerA:
	case OwnerB:
		subject, session = SubjectB, SessionB
	default:
		panic("policytest: SyntheticAuth only supports OwnerA/OwnerB")
	}
	return contracts.AuthContext{
		Principal: contracts.Principal{
			OwnerID: owner, SubjectID: subject,
			Role: contracts.RoleOwner, Channel: contracts.ChannelWeb,
		},
		SessionID:            session,
		AuthenticationMethod: contracts.AuthMethodPasskey,
		AuthTime:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		UVVerified:           true,
	}
}

// ---------------------------------------------------------------------------

// FakeAuthorizer returns a configured decision; the zero value denies.
type FakeAuthorizer struct {
	mu       sync.Mutex
	decision contracts.Decision
	err      error
	calls    []contracts.PolicyInput
}

var _ contracts.Authorizer = (*FakeAuthorizer)(nil)

// Set configures the next decisions and error.
func (f *FakeAuthorizer) Set(d contracts.Decision, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decision, f.err = d, err
}

// Decide records the input and returns the configured decision. An unset or
// invalid configured effect yields deny.
func (f *FakeAuthorizer) Decide(_ context.Context, in contracts.PolicyInput) (contracts.Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	d := f.decision
	if !d.Effect.Valid() || f.err != nil {
		d = contracts.Decision{Effect: contracts.EffectDeny, ReasonCode: "fake_default_deny", Revision: d.Revision}
	}
	return d, f.err
}

// Calls returns a copy of recorded inputs.
func (f *FakeAuthorizer) Calls() []contracts.PolicyInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// ---------------------------------------------------------------------------

// FakeGateVerifier: every gate disabled by default. Enable binds evidence to
// an exact BuildIdentity; Verify fails for any other build (stale evidence).
type FakeGateVerifier struct {
	mu       sync.Mutex
	evidence map[string]contracts.BuildIdentity
}

var _ contracts.GateVerifier = (*FakeGateVerifier)(nil)

// ErrPermanentGate is returned by Enable for a permanently disabled gate.
var ErrPermanentGate = errors.New("policytest: gate is permanently disabled")

// Enable records evidence for gate at build. Permanently disabled gates
// and invalid builds are refused.
func (f *FakeGateVerifier) Enable(gate string, build contracts.BuildIdentity) error {
	if gate == "" || contracts.IsPermanentlyDisabledGate(gate) {
		return ErrPermanentGate
	}
	if err := build.Validate(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.evidence == nil {
		f.evidence = map[string]contracts.BuildIdentity{}
	}
	f.evidence[gate] = build
	return nil
}

// Disable removes evidence for gate.
func (f *FakeGateVerifier) Disable(gate string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.evidence, gate)
}

// Verify implements contracts.GateVerifier.
func (f *FakeGateVerifier) Verify(ctx context.Context, gate string, build contracts.BuildIdentity) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(contracts.ErrGateDisabled, err)
	}
	if gate == "" || contracts.IsPermanentlyDisabledGate(gate) || build.Validate() != nil {
		return contracts.ErrGateDisabled
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ev, ok := f.evidence[gate]
	if !ok || ev != build {
		return contracts.ErrGateDisabled
	}
	return nil
}

// ---------------------------------------------------------------------------

// FakeFence is an in-memory PA-20 system state. Initial state is halted with
// mutations disabled, generations 0 and revision 1 (W0-01 exit: "initial
// fence halted"; system_state initialized halted).
type FakeFence struct {
	mu    sync.Mutex
	state contracts.SystemState
	err   error
}

var _ contracts.FenceReader = (*FakeFence)(nil)

// NewFakeFence returns a halted fence.
func NewFakeFence() *FakeFence {
	return &FakeFence{state: contracts.SystemState{Halted: true, Revision: 1}}
}

// Current implements contracts.FenceReader.
func (f *FakeFence) Current(ctx context.Context) (contracts.SystemState, error) {
	if err := ctx.Err(); err != nil {
		return contracts.SystemState{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return contracts.SystemState{}, f.err
	}
	return f.state, nil
}

// SetUnavailable makes Current fail with err (nil restores availability).
func (f *FakeFence) SetUnavailable(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// Halt halts, disables mutation and increments HaltGeneration.
func (f *FakeFence) Halt() contracts.Fence {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Halted, f.state.MutationEnabled = true, false
	f.state.HaltGeneration++
	f.state.Revision++
	return f.state.Fence()
}

// ResumeReadOnly clears halt without enabling mutations.
func (f *FakeFence) ResumeReadOnly() contracts.Fence {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Halted, f.state.MutationEnabled = false, false
	f.state.Revision++
	return f.state.Fence()
}

// ErrHalted is returned by EnableMutations while halted.
var ErrHalted = errors.New("policytest: halted")

// EnableMutations enables mutations; refused while halted (read-only resume
// and mutation enable are distinct steps, PA-20-A07).
func (f *FakeFence) EnableMutations() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state.Halted {
		return ErrHalted
	}
	f.state.MutationEnabled = true
	f.state.Revision++
	return nil
}

// Restore simulates a restore: new epoch, halted, mutations disabled.
func (f *FakeFence) Restore() contracts.Fence {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state.Halted, f.state.MutationEnabled = true, false
	f.state.RestoreEpoch++
	f.state.Revision++
	return f.state.Fence()
}

// ---------------------------------------------------------------------------

// FakeArtifactResolver stores refs per owner and resolves only exact
// (owner, ID, digest, labels) matches. Cross-owner lookups fail exactly like
// missing artifacts (no existence oracle).
type FakeArtifactResolver struct {
	mu   sync.Mutex
	refs map[contracts.UUID]map[contracts.UUID]contracts.Ref
}

var _ contracts.ArtifactResolver = (*FakeArtifactResolver)(nil)

// ErrArtifactNotFound is returned for unknown, cross-owner or mismatched refs.
var ErrArtifactNotFound = contracts.NewError(contracts.CodeNotFound, "artifact not found")

// Put stores ref for owner. Only OwnerA and OwnerB are accepted.
func (f *FakeArtifactResolver) Put(owner contracts.UUID, ref contracts.Ref) error {
	if owner != OwnerA && owner != OwnerB {
		return contracts.ErrInvalidRef
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refs == nil {
		f.refs = map[contracts.UUID]map[contracts.UUID]contracts.Ref{}
	}
	if f.refs[owner] == nil {
		f.refs[owner] = map[contracts.UUID]contracts.Ref{}
	}
	ref.Labels.SourceIDs = slices.Clone(ref.Labels.SourceIDs)
	f.refs[owner][ref.ID] = ref
	return nil
}

// Resolve implements contracts.ArtifactResolver.
func (f *FakeArtifactResolver) Resolve(ctx context.Context, auth contracts.AuthContext, ref contracts.Ref) (contracts.Ref, error) {
	if err := ctx.Err(); err != nil {
		return contracts.Ref{}, err
	}
	if auth.Validate() != nil || ref.Validate() != nil {
		return contracts.Ref{}, ErrArtifactNotFound
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stored, ok := f.refs[auth.Principal.OwnerID][ref.ID]
	if !ok || !stored.SameIdentity(ref) {
		return contracts.Ref{}, ErrArtifactNotFound
	}
	stored.Labels.SourceIDs = slices.Clone(stored.Labels.SourceIDs)
	return stored, nil
}

// ---------------------------------------------------------------------------

// FakePolicySource serves per-owner snapshots; unknown owner => unavailable.
type FakePolicySource struct {
	mu    sync.Mutex
	snaps map[contracts.UUID]policy.Snapshot
	err   error
}

var _ policy.PolicySource = (*FakePolicySource)(nil)

// ErrPolicyUnavailable is returned when no snapshot is configured.
var ErrPolicyUnavailable = errors.New("policytest: policy unavailable")

// SetActive installs snap as the active revision for snap.OwnerID.
func (f *FakePolicySource) SetActive(snap policy.Snapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.snaps == nil {
		f.snaps = map[contracts.UUID]policy.Snapshot{}
	}
	snap.Rules = slices.Clone(snap.Rules)
	f.snaps[snap.OwnerID] = snap
}

// SetUnavailable makes Active fail with err (nil restores availability).
func (f *FakePolicySource) SetUnavailable(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// Active implements policy.PolicySource.
func (f *FakePolicySource) Active(ctx context.Context, owner contracts.UUID) (policy.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return policy.Snapshot{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return policy.Snapshot{}, f.err
	}
	s, ok := f.snaps[owner]
	if !ok {
		return policy.Snapshot{}, ErrPolicyUnavailable
	}
	s.Rules = slices.Clone(s.Rules)
	return s, nil
}
