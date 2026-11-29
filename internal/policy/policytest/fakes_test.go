package policytest

import (
	"context"
	"errors"
	"testing"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func TestFakesDefaultSafe(t *testing.T) {
	ctx := context.Background()
	var a FakeAuthorizer
	if d, err := a.Decide(ctx, contracts.PolicyInput{}); err != nil || d.Effect != contracts.EffectDeny {
		t.Fatalf("zero FakeAuthorizer: %+v %v", d, err)
	}
	a.Set(contracts.Decision{Effect: contracts.EffectAllow}, errors.New("boom"))
	if d, _ := a.Decide(ctx, contracts.PolicyInput{}); d.Effect != contracts.EffectDeny {
		t.Fatal("FakeAuthorizer allowed alongside error")
	}
	if len(a.Calls()) != 2 {
		t.Fatal("calls not recorded")
	}

	var g FakeGateVerifier
	b := contracts.BuildIdentity{SourceRevision: "c", ImageDigest: contracts.SHA256([]byte("i")), ConfigDigest: contracts.SHA256([]byte("c")), SchemaVersion: 1, PolicyRevision: 1}
	if err := g.Verify(ctx, "any_gate", b); !errors.Is(err, contracts.ErrGateDisabled) {
		t.Fatal("gate enabled by default")
	}
	if err := g.Enable("any_gate", b); err != nil {
		t.Fatal(err)
	}
	if err := g.Verify(ctx, "any_gate", b); err != nil {
		t.Fatal(err)
	}
	b2 := b
	b2.SchemaVersion = 2
	if err := g.Verify(ctx, "any_gate", b2); err == nil {
		t.Fatal("stale evidence accepted")
	}
	g.Disable("any_gate")
	if g.Verify(ctx, "any_gate", b) == nil {
		t.Fatal("disabled gate verified")
	}

	f := NewFakeFence()
	st, err := f.Current(ctx)
	if err != nil || !st.Halted || st.MutationEnabled || st.Validate() != nil {
		t.Fatalf("initial fence %+v %v", st, err)
	}
	if f.EnableMutations() == nil {
		t.Fatal("mutation enabled while halted")
	}

	var r FakeArtifactResolver
	ref := contracts.Ref{ID: contracts.NewV7(), Digest: contracts.SHA256([]byte("x")),
		Labels: contracts.LabelEnvelope{Integrity: contracts.IntegrityDerived, Confidentiality: contracts.ConfidentialityPersonal, Residency: contracts.ResidencyHostedAllowed}}
	if err := r.Put(OwnerA, ref); err != nil {
		t.Fatal(err)
	}
	if err := r.Put(contracts.NewV4(), ref); err == nil {
		t.Fatal("non-synthetic owner accepted")
	}
	if _, err := r.Resolve(ctx, SyntheticAuth(OwnerA), ref); err != nil {
		t.Fatal(err)
	}
	_, errB := r.Resolve(ctx, SyntheticAuth(OwnerB), ref)
	missing := ref
	missing.ID = contracts.NewV7()
	_, errMissing := r.Resolve(ctx, SyntheticAuth(OwnerA), missing)
	if errB == nil || errB.Error() != errMissing.Error() {
		t.Fatalf("cross-owner resolve must look like not-found: %v vs %v", errB, errMissing)
	}

	var p FakePolicySource
	if _, err := p.Active(ctx, OwnerA); err == nil {
		t.Fatal("policy available by default")
	}
}
