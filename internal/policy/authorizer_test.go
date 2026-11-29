package policy_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/quick"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/policy"
	"github.com/dipjyotimetia/personal-agent-os/internal/policy/policytest"
)

var (
	capA   = contracts.MustParseUUID("000000ca-0000-4000-8000-0000000000ca")
	capB   = contracts.MustParseUUID("000000cb-0000-4000-8000-0000000000cb")
	runA   = contracts.MustParseUUID("000000aa-0000-7000-8000-0000000000aa")
	now    = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	target = contracts.Target{Origin: "https://api.example.test", Path: "/v1/events", Method: "POST", Operation: "calendar.events.insert", ResourceID: "cal:primary"}
	build  = contracts.BuildIdentity{SourceRevision: "synthetic-commit", ImageDigest: contracts.SHA256([]byte("img")),
		ConfigDigest: contracts.SHA256([]byte("cfg")), SchemaVersion: 1, PolicyRevision: 3}
)

type env struct {
	fence     *policytest.FakeFence
	policies  *policytest.FakePolicySource
	artifacts *policytest.FakeArtifactResolver
	gates     *policytest.FakeGateVerifier
	authz     *policy.ReferenceAuthorizer
	refA      contracts.Ref
	refB      contracts.Ref // owned by OwnerB
}

func refFor(content string, l contracts.LabelEnvelope) contracts.Ref {
	return contracts.Ref{ID: contracts.NewV7(), Digest: contracts.SHA256([]byte(content)), Labels: l}
}

func personal() contracts.LabelEnvelope {
	return contracts.LabelEnvelope{Integrity: contracts.IntegrityOwnerConfirmed, Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyHostedAllowed}
}

func baseRule() policy.Rule {
	return policy.Rule{CapabilityID: capA, Target: target, Effect: contracts.EffectAllow, Mutating: true,
		MaxConfidentiality: contracts.ConfidentialityConfidential}
}

// newEnv builds a resumed, mutation-enabled environment whose baseInput is
// allowed, so each test can show that a single change denies.
func newEnv(t *testing.T, rules ...policy.Rule) *env {
	t.Helper()
	e := &env{
		fence:     policytest.NewFakeFence(),
		policies:  &policytest.FakePolicySource{},
		artifacts: &policytest.FakeArtifactResolver{},
		gates:     &policytest.FakeGateVerifier{},
	}
	e.fence.ResumeReadOnly()
	if err := e.fence.EnableMutations(); err != nil {
		t.Fatal(err)
	}
	if len(rules) == 0 {
		rules = []policy.Rule{baseRule()}
	}
	e.policies.SetActive(policy.Snapshot{OwnerID: policytest.OwnerA, Revision: 3, Rules: rules})
	e.policies.SetActive(policy.Snapshot{OwnerID: policytest.OwnerB, Revision: 7, Rules: rules})
	e.refA = refFor("a", personal())
	e.refB = refFor("b", personal())
	if err := e.artifacts.Put(policytest.OwnerA, e.refA); err != nil {
		t.Fatal(err)
	}
	if err := e.artifacts.Put(policytest.OwnerB, e.refB); err != nil {
		t.Fatal(err)
	}
	a, err := policy.NewReferenceAuthorizer(policy.Config{Policies: e.policies, Fence: e.fence,
		Artifacts: e.artifacts, Gates: e.gates, Build: build, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	e.authz = a
	return e
}

func (e *env) baseInput(t *testing.T) contracts.PolicyInput {
	t.Helper()
	st, err := e.fence.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return contracts.PolicyInput{
		Auth: policytest.SyntheticAuth(policytest.OwnerA),
		Scope: contracts.Scope{OwnerID: policytest.OwnerA, ResourceIDs: []string{"cal:primary"}, Purpose: "calendar.sync",
			CapabilityIDs: []contracts.UUID{capA}, Deadline: now.Add(time.Hour)},
		RunID: runA, CapabilityID: capA, Target: target, Input: []contracts.Ref{e.refA},
		Fence: st.Fence(), PolicyRevision: 3,
	}
}

func decide(t *testing.T, e *env, in contracts.PolicyInput) (contracts.Decision, error) {
	t.Helper()
	return e.authz.Decide(context.Background(), in)
}

func expectDeny(t *testing.T, e *env, in contracts.PolicyInput, reason string) {
	t.Helper()
	d, _ := decide(t, e, in)
	if d.Effect != contracts.EffectDeny || d.Allowed() {
		t.Fatalf("expected deny (%s), got %+v", reason, d)
	}
	if d.ReasonCode != reason {
		t.Fatalf("deny reason %q, want %q", d.ReasonCode, reason)
	}
}

func TestBaselineAllowed(t *testing.T) {
	e := newEnv(t)
	d, err := decide(t, e, e.baseInput(t))
	if err != nil || !d.Allowed() || d.Revision != 3 {
		t.Fatalf("baseline not allowed: %+v %v", d, err)
	}
}

func TestPA01_A01_DenyTable(t *testing.T) {
	e := newEnv(t)
	cases := map[string]struct {
		mut    func(*contracts.PolicyInput)
		reason string
	}{
		"unknown label": {func(p *contracts.PolicyInput) { p.Input[0].Labels.Integrity = "trusted" }, policy.ReasonInputRefInvalid},
		"missing label": {func(p *contracts.PolicyInput) { p.Input[0].Labels = contracts.LabelEnvelope{} }, policy.ReasonInputRefInvalid},
		"label downgrade hint": {func(p *contracts.PolicyInput) {
			p.Input[0].Labels.Confidentiality = contracts.ConfidentialityPublic
		}, policy.ReasonInputRefUnknown},
		"unknown ref":             {func(p *contracts.PolicyInput) { p.Input[0].ID = contracts.NewV7() }, policy.ReasonInputRefUnknown},
		"digest mismatch":         {func(p *contracts.PolicyInput) { p.Input[0].Digest = contracts.SHA256([]byte("other")) }, policy.ReasonInputRefUnknown},
		"zero capability":         {func(p *contracts.PolicyInput) { p.CapabilityID = contracts.UUID{} }, policy.ReasonCapabilityInvalid},
		"capability not in scope": {func(p *contracts.PolicyInput) { p.CapabilityID = capB }, policy.ReasonCapabilityOutOfScope},
		"unknown target": {func(p *contracts.PolicyInput) {
			p.Target.Path = "/v1/admin"
		}, policy.ReasonNoMatchingRule},
		"invalid target":     {func(p *contracts.PolicyInput) { p.Target.Origin = "http://api.example.test" }, policy.ReasonTargetInvalid},
		"resource not scope": {func(p *contracts.PolicyInput) { p.Target.ResourceID = "cal:other" }, policy.ReasonResourceOutOfScope},
		"zero run":           {func(p *contracts.PolicyInput) { p.RunID = contracts.UUID{} }, policy.ReasonRunInvalid},
		"owner mismatch":     {func(p *contracts.PolicyInput) { p.Scope.OwnerID = policytest.OwnerB }, policy.ReasonOwnerMismatch},
		"empty scope":        {func(p *contracts.PolicyInput) { p.Scope.CapabilityIDs = nil }, policy.ReasonScopeEmpty},
		"expired scope":      {func(p *contracts.PolicyInput) { p.Scope.Deadline = now }, policy.ReasonScopeExpired},
		"stale fence halt":   {func(p *contracts.PolicyInput) { p.Fence.HaltGeneration++ }, policy.ReasonFenceStale},
		"stale fence epoch":  {func(p *contracts.PolicyInput) { p.Fence.RestoreEpoch++ }, policy.ReasonFenceStale},
		"negative fence":     {func(p *contracts.PolicyInput) { p.Fence.RestoreEpoch = -1 }, policy.ReasonFenceInvalid},
		"stale policy":       {func(p *contracts.PolicyInput) { p.PolicyRevision = 2 }, policy.ReasonPolicyRevisionStale},
		"zero auth time":     {func(p *contracts.PolicyInput) { p.Auth.AuthTime = time.Time{} }, policy.ReasonAuthInvalid},
		"unknown owner auth": {func(p *contracts.PolicyInput) { p.Auth.Principal.OwnerID = contracts.UUID{} }, policy.ReasonAuthInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			in := e.baseInput(t)
			in.Input = append([]contracts.Ref(nil), in.Input...)
			c.mut(&in)
			expectDeny(t, e, in, c.reason)
		})
	}
}

func TestPA01_A01_UnknownLabelDenied(t *testing.T) {
	e := newEnv(t)
	in := e.baseInput(t)
	in.Input = []contracts.Ref{e.refA, {ID: contracts.NewV7(), Digest: contracts.SHA256([]byte("x")),
		Labels: contracts.LabelEnvelope{Integrity: contracts.IntegrityDerived, Confidentiality: "unknown", Residency: contracts.ResidencyHostedAllowed}}}
	expectDeny(t, e, in, policy.ReasonInputRefInvalid)
}

func TestPA01_A01_StaleFenceDenied(t *testing.T) {
	e := newEnv(t)
	in := e.baseInput(t)
	e.fence.Halt()
	expectDeny(t, e, in, policy.ReasonHalted)
	e.fence.ResumeReadOnly()
	if err := e.fence.EnableMutations(); err != nil {
		t.Fatal(err)
	}
	// Old fence (captured before halt) is stale after resume.
	expectDeny(t, e, in, policy.ReasonFenceStale)
	// Restore increments epoch; even a fresh fence is denied until resume.
	e.fence.Restore()
	expectDeny(t, e, e.baseInput(t), policy.ReasonHalted)
}

func TestPA01_A01_InitialFenceHaltedDenies(t *testing.T) {
	e := newEnv(t)
	fresh := policytest.NewFakeFence()
	st, _ := fresh.Current(context.Background())
	if !st.Halted || st.MutationEnabled {
		t.Fatalf("initial fence not halted: %+v", st)
	}
	a, err := policy.NewReferenceAuthorizer(policy.Config{Policies: e.policies, Fence: fresh, Artifacts: e.artifacts,
		Gates: e.gates, Build: build, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	in := e.baseInput(t)
	in.Fence = st.Fence()
	d, _ := a.Decide(context.Background(), in)
	if d.Effect != contracts.EffectDeny || d.ReasonCode != policy.ReasonHalted {
		t.Fatalf("initial halted fence allowed: %+v", d)
	}
}

func TestPA01_A01_MutationDisabledAfterReadOnlyResume(t *testing.T) {
	e := newEnv(t)
	e.fence.Halt()
	e.fence.ResumeReadOnly()
	expectDeny(t, e, e.baseInput(t), policy.ReasonMutationDisabled)
	// A non-mutating rule is permitted in read-only mode.
	r := baseRule()
	r.Mutating = false
	e2 := newEnv(t, r)
	e2.fence.Halt()
	e2.fence.ResumeReadOnly()
	if d, err := decide(t, e2, e2.baseInput(t)); err != nil || !d.Allowed() {
		t.Fatalf("read-only rule denied: %+v %v", d, err)
	}
}

// PA-01-A02: authority derives only from the verified AuthContext the
// trusted caller passes. A forged scope/principal for another owner, or
// another owner's artifacts, cannot produce an allow.
func TestPA01_A02_ForgedPrincipalDenied(t *testing.T) {
	e := newEnv(t)

	// Scope claims owner B while the verified auth is owner A.
	in := e.baseInput(t)
	in.Scope.OwnerID = policytest.OwnerB
	expectDeny(t, e, in, policy.ReasonOwnerMismatch)

	// Auth for owner A, scope owner A, but referencing owner B's artifact:
	// resolver is owner-scoped and returns not-found (no existence oracle).
	in = e.baseInput(t)
	in.Input = []contracts.Ref{e.refB}
	expectDeny(t, e, in, policy.ReasonInputRefUnknown)

	// Principal role escalation is impossible (no admin role); emergency
	// halt identity may not authorize actions.
	in = e.baseInput(t)
	in.Auth.Principal.Role = "admin"
	expectDeny(t, e, in, policy.ReasonAuthInvalid)
	in.Auth.Principal.Role = contracts.RoleEmergencyHalt
	expectDeny(t, e, in, policy.ReasonRoleNotPermitted)

	// Model-supplied policy edit: a revision that is not the active one.
	in = e.baseInput(t)
	in.PolicyRevision = 99
	expectDeny(t, e, in, policy.ReasonPolicyRevisionStale)

	// Owner B's policy revision is not owner A's.
	in = e.baseInput(t)
	in.PolicyRevision = 7
	expectDeny(t, e, in, policy.ReasonPolicyRevisionStale)
}

// PA-01-A03 (partial): unavailable policy or disabled gate => no dispatch.
func TestPA01_A03_UnavailablePolicyDenied(t *testing.T) {
	e := newEnv(t)
	e.policies.SetUnavailable(errors.New("db down"))
	d, err := decide(t, e, e.baseInput(t))
	if d.Effect != contracts.EffectDeny || d.ReasonCode != policy.ReasonPolicyUnavailable {
		t.Fatalf("unavailable policy: %+v", d)
	}
	if contracts.CodeOf(err) != contracts.CodeUnavailable {
		t.Fatalf("error code %v", err)
	}
	e.policies.SetUnavailable(nil)

	in := e.baseInput(t)
	e.fence.SetUnavailable(errors.New("witness mismatch"))
	d, err = decide(t, e, in)
	if d.Effect != contracts.EffectDeny || d.ReasonCode != policy.ReasonFenceUnavailable || err == nil {
		t.Fatalf("unavailable fence: %+v %v", d, err)
	}
}

func TestPA01_A03_DisabledGateDenied(t *testing.T) {
	r := baseRule()
	r.Gate = "calendar_write"
	e := newEnv(t, r)
	expectDeny(t, e, e.baseInput(t), policy.ReasonGateDisabled) // default disabled

	if err := e.gates.Enable("calendar_write", build); err != nil {
		t.Fatal(err)
	}
	if d, err := decide(t, e, e.baseInput(t)); err != nil || !d.Allowed() {
		t.Fatalf("enabled gate denied: %+v %v", d, err)
	}

	// Stale evidence: bound to a different build => disabled.
	stale := build
	stale.ImageDigest = contracts.SHA256([]byte("old image"))
	if err := e.gates.Enable("calendar_write", stale); err != nil {
		t.Fatal(err)
	}
	expectDeny(t, e, e.baseInput(t), policy.ReasonGateDisabled)
}

func TestPA01_A03_PermanentGatesNeverEnable(t *testing.T) {
	for _, g := range contracts.PermanentlyDisabledGates() {
		r := baseRule()
		r.Gate = g
		e := newEnv(t, r)
		if err := e.gates.Enable(g, build); err == nil {
			t.Fatalf("fake enabled permanent gate %s", g)
		}
		expectDeny(t, e, e.baseInput(t), policy.ReasonGateDisabled)
		// Even a verifier that approves everything cannot enable them.
		guarded := policy.GuardGates(allowAll{})
		if err := guarded.Verify(context.Background(), g, build); !errors.Is(err, contracts.ErrGateDisabled) {
			t.Fatalf("guard let permanent gate %s through", g)
		}
	}
	if err := policy.GuardGates(allowAll{}).Verify(context.Background(), "calendar_write", build); err != nil {
		t.Fatalf("guard blocked ordinary gate: %v", err)
	}
	if err := policy.GuardGates(nil).Verify(context.Background(), "calendar_write", build); err == nil {
		t.Fatal("nil verifier allowed")
	}
	if err := policy.GuardGates(allowAll{}).Verify(context.Background(), "calendar_write", contracts.BuildIdentity{}); err == nil {
		t.Fatal("invalid build allowed")
	}
}

type allowAll struct{}

func (allowAll) Verify(context.Context, string, contracts.BuildIdentity) error { return nil }

func TestPA04_LabelsBoundToRule(t *testing.T) {
	e := newEnv(t)
	restricted := refFor("r", contracts.LabelEnvelope{Integrity: contracts.IntegrityDerived,
		Confidentiality: contracts.ConfidentialityRestricted, Residency: contracts.ResidencyHostedAllowed})
	local := refFor("l", contracts.LabelEnvelope{Integrity: contracts.IntegrityDerived,
		Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyLocalOnly})
	for _, r := range []contracts.Ref{restricted, local} {
		if err := e.artifacts.Put(policytest.OwnerA, r); err != nil {
			t.Fatal(err)
		}
	}
	in := e.baseInput(t)
	in.Input = []contracts.Ref{e.refA, restricted}
	expectDeny(t, e, in, policy.ReasonConfidentialityExceeded)
	in.Input = []contracts.Ref{local, e.refA}
	expectDeny(t, e, in, policy.ReasonResidencyLocalOnly)
}

func TestRuleCombination(t *testing.T) {
	ask := baseRule()
	ask.Effect = contracts.EffectAsk
	e := newEnv(t, baseRule(), ask)
	d, err := decide(t, e, e.baseInput(t))
	if err != nil || d.Effect != contracts.EffectAsk {
		t.Fatalf("allow+ask = %+v", d)
	}
	deny := baseRule()
	deny.Effect = contracts.EffectDeny
	for _, c := range []struct {
		rules  []policy.Rule
		reason string
	}{
		{[]policy.Rule{baseRule(), ask, deny}, policy.ReasonRuleDeny},
		{[]policy.Rule{withEffect("maybe")}, policy.ReasonRuleInvalid},
		{[]policy.Rule{withMax("")}, policy.ReasonRuleInvalid},
	} {
		e := newEnv(t, c.rules...)
		expectDeny(t, e, e.baseInput(t), c.reason)
	}
}

func withEffect(eff contracts.Effect) policy.Rule {
	r := baseRule()
	r.Effect = eff
	return r
}

func withMax(c contracts.Confidentiality) policy.Rule {
	r := baseRule()
	r.MaxConfidentiality = c
	return r
}

func TestNewReferenceAuthorizerRequiresDeps(t *testing.T) {
	if _, err := policy.NewReferenceAuthorizer(policy.Config{}); !errors.Is(err, policy.ErrMissingDependency) {
		t.Fatal("missing deps accepted")
	}
	var nilAuthz *policy.ReferenceAuthorizer
	if d, err := nilAuthz.Decide(context.Background(), contracts.PolicyInput{}); d.Allowed() || err == nil {
		t.Fatal("nil authorizer allowed")
	}
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, err := e.authz.Decide(ctx, e.baseInput(t)); d.Allowed() || err == nil {
		t.Fatal("cancelled context allowed")
	}
}

// Property: the zero PolicyInput and each of several single-field
// corruptions of the allowed baseline (forged session, missing purpose,
// different method, future fence, label hint mismatch, unknown channel)
// always deny.
func TestPA01_A01_ZeroInputDenied(t *testing.T) {
	e := newEnv(t)
	if d, _ := decide(t, e, contracts.PolicyInput{}); d.Allowed() {
		t.Fatal("zero input allowed")
	}
	f := func(flip uint8) bool {
		in := e.baseInput(t)
		in.Input = append([]contracts.Ref(nil), in.Input...)
		switch flip % 6 {
		case 0:
			in.Auth.SessionID = contracts.UUID{}
		case 1:
			in.Scope.Purpose = ""
		case 2:
			in.Target.Method = "GET"
		case 3:
			in.Fence.HaltGeneration += int64(flip) + 1
		case 4:
			in.Input[0].Labels.Tainted = true
		case 5:
			in.Auth.Principal.Channel = "model"
		}
		d, _ := e.authz.Decide(context.Background(), in)
		return d.Effect == contracts.EffectDeny
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 300}); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentDecideRace(t *testing.T) {
	e := newEnv(t)
	in := e.baseInput(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if i == 0 && j == 25 {
					e.fence.Halt()
				}
				if d, _ := e.authz.Decide(context.Background(), in); !d.Effect.Valid() {
					t.Errorf("invalid effect %q", d.Effect)
				}
			}
		}(i)
	}
	wg.Wait()
	if d, _ := e.authz.Decide(context.Background(), in); d.Allowed() {
		t.Fatal("allowed after halt")
	}
}
