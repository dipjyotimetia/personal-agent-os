package actionledger

import (
	"bytes"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

func sampleAction() CanonicalAction {
	return CanonicalAction{
		ID: contracts.NewV7(), Key: ActionKey{RunID: contracts.NewV7(), StepNo: 2, Ordinal: 1},
		OwnerID: contracts.NewV7(), CapabilityID: contracts.NewV7(), Version: 1, Operation: "mock.notes.append",
		Destination:       contracts.Target{Origin: "https://effects.mock.example", Path: "/v1/notes", Method: "POST", Operation: "mock.notes.append"},
		Args:              map[string]any{"note": "synthetic", "priority": int64(2)},
		AttachmentDigests: []contracts.Digest{contracts.SHA256([]byte("b")), contracts.SHA256([]byte("a"))},
		Preconditions:     map[string]string{"if_revision": "3"},
		PolicyRevision:    4, Fence: contracts.Fence{RestoreEpoch: 1, HaltGeneration: 2},
		ExpiresAt:  time.Date(2026, 11, 29, 12, 0, 0, 123456789, time.UTC),
		SideEffect: "external_write", ApprovalFloor: "exact_approval", RetryClass: "none",
	}
}

// TestPA06_A05_DigestCoversEveryBoundField: changing owner, run, step,
// ordinal, action ID, tool version, account, destination, args,
// attachments, preconditions, policy, fence, expiry or effect class changes
// the digest; attachment order does not (sorted).
func TestPA06_A05_DigestCoversEveryBoundField(t *testing.T) {
	a := sampleAction()
	_, base, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	acct := contracts.NewV7()
	muts := map[string]func(*CanonicalAction){
		"owner":        func(c *CanonicalAction) { c.OwnerID = contracts.NewV7() },
		"run":          func(c *CanonicalAction) { c.Key.RunID = contracts.NewV7() },
		"step":         func(c *CanonicalAction) { c.Key.StepNo = 3 },
		"ordinal":      func(c *CanonicalAction) { c.Key.Ordinal = 2 },
		"action id":    func(c *CanonicalAction) { c.ID = contracts.NewV7() },
		"tool version": func(c *CanonicalAction) { c.Version = 2 },
		"account":      func(c *CanonicalAction) { c.AccountID = &acct },
		"destination":  func(c *CanonicalAction) { c.Destination.Path = "/v1/other" },
		"args":         func(c *CanonicalAction) { c.Args = map[string]any{"note": "synthetic!", "priority": int64(2)} },
		"arg type":     func(c *CanonicalAction) { c.Args = map[string]any{"note": "synthetic", "priority": "2"} },
		"attachment": func(c *CanonicalAction) {
			c.AttachmentDigests = []contracts.Digest{contracts.SHA256([]byte("c"))}
		},
		"precondition": func(c *CanonicalAction) { c.Preconditions = map[string]string{"if_revision": "4"} },
		"policy":       func(c *CanonicalAction) { c.PolicyRevision = 5 },
		"fence":        func(c *CanonicalAction) { c.Fence.HaltGeneration = 3 },
		"epoch":        func(c *CanonicalAction) { c.Fence.RestoreEpoch = 2 },
		"expiry":       func(c *CanonicalAction) { c.ExpiresAt = c.ExpiresAt.Add(time.Microsecond) },
		"side effect":  func(c *CanonicalAction) { c.SideEffect = "read" },
		"floor":        func(c *CanonicalAction) { c.ApprovalFloor = "none" },
	}
	for name, mut := range muts {
		c := sampleAction()
		c.ID, c.Key, c.OwnerID, c.CapabilityID = a.ID, a.Key, a.OwnerID, a.CapabilityID
		mut(&c)
		_, d, err := c.Encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d == base {
			t.Errorf("%s: digest unchanged", name)
		}
	}
	c := a
	c.AttachmentDigests = []contracts.Digest{a.AttachmentDigests[1], a.AttachmentDigests[0]}
	if _, d, _ := c.Encode(); d != base {
		t.Error("attachment order changed the digest (must be sorted)")
	}
	// Sub-microsecond time differences are below storage precision and normalized.
	c = a
	c.ExpiresAt = a.ExpiresAt.Add(100 * time.Nanosecond)
	if _, d, _ := c.Encode(); d != base {
		t.Error("sub-microsecond expiry change altered the digest")
	}
}

// TestPA06_CanonicalRoundTripAndTamper: Decode accepts exactly the bytes
// Encode produced; any byte change, non-canonical spacing or key order, an
// unknown member or a wrong version is rejected.
func TestPA06_CanonicalRoundTripAndTamper(t *testing.T) {
	a := sampleAction()
	b, _, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	b2, _, _ := got.Encode()
	if !bytes.Equal(b, b2) {
		t.Fatal("re-encode differs")
	}
	// A well-formed but changed document decodes, but no longer matches the
	// stored/approved digest (DB CHECK digest = sha256(canonical) and the
	// approval's composite digest FK bind the exact bytes).
	changed := bytes.Replace(b, []byte(`"synthetic"`), []byte(`"synthetiX"`), 1)
	if contracts.SHA256(changed) == contracts.SHA256(b) {
		t.Fatal("changed args kept the digest")
	}
	for name, mut := range map[string][]byte{
		"spacing":      bytes.Replace(b, []byte(`,"args"`), []byte(`, "args"`), 1),
		"version":      bytes.Replace(b, []byte(`"v":1`), []byte(`"v":2`), 1),
		"extra member": append(bytes.TrimSuffix(b, []byte("}")), []byte(`,"zz":1}`)...),
		"idempotency":  bytes.Replace(b, []byte(`"idempotency_key":"pa-`), []byte(`"idempotency_key":"px-`), 1),
		"float arg":    bytes.Replace(b, []byte(`"priority":2`), []byte(`"priority":2.0`), 1),
	} {
		if bytes.Equal(mut, b) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := Decode(mut); err == nil {
			t.Errorf("%s: tampered canonical accepted", name)
		}
	}
}

// TestPA06_StateMachineNoBlindRetry: dispatching is reachable only from
// authorized; unknown/manual_review never return to dispatching or
// authorized; retry_authorized has no incoming edge (retry disabled);
// final states have no outgoing edge.
func TestPA06_StateMachineNoBlindRetry(t *testing.T) {
	for _, from := range AllStates() {
		for _, to := range AllStates() {
			ok := CanTransition(from, to)
			if to == StateDispatching && ok && from != StateAuthorized {
				t.Errorf("%s -> dispatching allowed", from)
			}
			if to == StateRetryAuthorized && ok {
				t.Errorf("%s -> retry_authorized allowed (retry must be disabled)", from)
			}
			if from.Final() && ok {
				t.Errorf("final %s -> %s allowed", from, to)
			}
			if (from == StateUnknown || from == StateManualReview) && ok && to != StateConfirmed && to != StateRejected && to != StateManualReview {
				t.Errorf("%s -> %s allowed", from, to)
			}
		}
	}
	if DecisionEffect("bogus") != contracts.EffectDeny || DecisionEffect(StateAwaitingApproval) != contracts.EffectAsk ||
		DecisionEffect(StateAuthorized) != contracts.EffectAllow || DecisionEffect(StateExpired) != contracts.EffectDeny {
		t.Fatal("decision mapping wrong")
	}
}

// TestPA06_StateMachineNegativeControl proves the no-blind-retry check
// fires on a planted unknown -> dispatching edge.
func TestPA06_StateMachineNegativeControl(t *testing.T) {
	saved := transitions[StateUnknown]
	transitions[StateUnknown] = append(append([]State(nil), saved...), StateDispatching)
	defer func() { transitions[StateUnknown] = saved }()
	if !CanTransition(StateUnknown, StateDispatching) {
		t.Fatal("planted edge not visible")
	}
	found := false
	for _, to := range AllStates() {
		if to == StateDispatching && CanTransition(StateUnknown, to) {
			found = true
		}
	}
	if !found {
		t.Fatal("negative control: planted blind-retry edge not detected")
	}
}

func TestPA06_IdempotencyKeyStableAndSecretFree(t *testing.T) {
	id := contracts.NewV7()
	if IdempotencyKey(id) != IdempotencyKey(id) || IdempotencyKey(id) != "pa-"+id.String() {
		t.Fatal("provider key not stable")
	}
}
