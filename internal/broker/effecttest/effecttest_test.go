package effecttest

import (
	"context"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func action() actionledger.CanonicalAction {
	return actionledger.CanonicalAction{ID: contracts.NewV7(),
		Key: actionledger.ActionKey{RunID: contracts.NewV7(), StepNo: 1}, OwnerID: contracts.NewV7(),
		CapabilityID: contracts.NewV7(), Version: 1, Operation: capabilities.OpMockNotesAppend,
		Destination: capabilities.MockCatalog()[capabilities.OpMockNotesAppend].Targets[0],
		Args:        map[string]any{"note": "synthetic"}, PolicyRevision: 1, ExpiresAt: time.Now().Add(time.Hour),
		SideEffect: "external_write", ApprovalFloor: "exact_approval", RetryClass: "none"}
}

func cred(t *testing.T, s *Server, a actionledger.CanonicalAction) broker.Credential {
	t.Helper()
	c, err := Credentials{Server: s}.ForLease(context.Background(), broker.LeaseBinding{LeaseID: contracts.NewV7(),
		ActionID: a.ID, ProviderKey: actionledger.IdempotencyKey(a.ID)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestPA19_A02_IndependentEffectRecorderFaultMatrix: the adapter's
// classification of every fault and the independent server store agree;
// only definitive provider evidence yields applied/rejected; every
// ambiguous case is unknown regardless of whether the effect happened.
func TestPA19_A02_IndependentEffectRecorderFaultMatrix(t *testing.T) {
	ctx := context.Background()
	s := NewServer()
	defer s.Close()
	ad := &Adapter{Server: s, Timeout: 200 * time.Millisecond}
	s.Delay = 400 * time.Millisecond
	cases := []struct {
		name    string
		fault   Fault
		kind    broker.ResultKind
		reason  string
		effects int
	}{
		{"ok", FaultNone, broker.ResultApplied, "", 1},
		{"commit then disconnect", FaultCommitThenDisconnect, broker.ResultUnknown, "transport_error", 1},
		{"delayed commit after timeout", FaultDelayedCommit, broker.ResultUnknown, "timeout", 1},
		{"5xx before commit", Fault5xxNoCommit, broker.ResultUnknown, "server_error", 0},
		{"commit then 5xx", FaultCommitThen5xx, broker.ResultUnknown, "server_error", 1},
		{"definitive reject", FaultRejectDefinitive, broker.ResultRejected, "", 0},
		{"malformed oversized result", FaultMalformedResult, broker.ResultUnknown, "result_oversize", 1},
	}
	for _, c := range cases {
		a := action()
		s.InjectWrite(c.fault)
		res := ad.Execute(ctx, a, actionledger.IdempotencyKey(a.ID), cred(t, s, a))
		s.WaitIdle()
		if res.Kind != c.kind || res.Reason != c.reason {
			t.Errorf("%s: result = %+v, want kind %d reason %q", c.name, res, c.kind, c.reason)
		}
		if got := s.EffectsFor(actionledger.IdempotencyKey(a.ID)); got != c.effects {
			t.Errorf("%s: independent effects = %d, want %d", c.name, got, c.effects)
		}
		before := s.TotalEffects()
		obs, err := ad.Observe(ctx, a, actionledger.IdempotencyKey(a.ID))
		if err != nil {
			t.Fatal(err)
		}
		wantObs := actionledger.ObsNoEffect
		if c.effects == 1 {
			wantObs = actionledger.ObsEffect
		}
		if obs.Kind != wantObs {
			t.Errorf("%s: observation = %s, want %s", c.name, obs.Kind, wantObs)
		}
		if s.TotalEffects() != before {
			t.Errorf("%s: observation changed the provider store", c.name)
		}
	}
	// Wrong credential (lease bound to another action) is never applied and
	// is not classified as a definitive rejection.
	a, b := action(), action()
	res := ad.Execute(ctx, b, actionledger.IdempotencyKey(b.ID), cred(t, s, a))
	if res.Kind != broker.ResultUnknown || s.EffectsFor(actionledger.IdempotencyKey(b.ID)) != 0 {
		t.Errorf("credential of action A used for B: %+v", res)
	}
	// An arbitrary destination is refused before any request.
	reqs := s.WriteRequests()
	c := action()
	c.Destination.Origin = "https://attacker.example"
	if res := ad.Execute(ctx, c, actionledger.IdempotencyKey(c.ID), cred(t, s, c)); res.Reason != "adapter_refused" || s.WriteRequests() != reqs {
		t.Errorf("arbitrary origin not refused: %+v", res)
	}
	s.InjectObserveUnavailable(1)
	if obs, _ := ad.Observe(ctx, a, actionledger.IdempotencyKey(a.ID)); obs.Kind != actionledger.ObsInconclusive {
		t.Errorf("unavailable observation = %s, want inconclusive", obs.Kind)
	}
}

// TestPA19_A02_NonIdempotentProviderNegativeControl proves the independent
// store counts a blind duplicate send (so a broker retry bug would fail the
// fault-matrix tests): sending the same key twice records two effects.
func TestPA19_A02_NonIdempotentProviderNegativeControl(t *testing.T) {
	ctx := context.Background()
	s := NewServer()
	defer s.Close()
	ad := &Adapter{Server: s}
	a := action()
	k := actionledger.IdempotencyKey(a.ID)
	cr := cred(t, s, a)
	ad.Execute(ctx, a, k, cr)
	ad.Execute(ctx, a, k, cr)
	if got := s.EffectsFor(k); got != 2 {
		t.Fatalf("duplicate send recorded %d effects, want 2 (recorder must not dedupe)", got)
	}
}
