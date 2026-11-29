//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker"
	"github.com/dipjyotimetia/personal-agent-os/internal/broker/effecttest"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

var errCrash = errors.New("synthetic crash")

// crashAt returns a broker fault hook that "crashes" (aborts Dispatch with
// no further writes) at checkpoint cp.
func crashAt(cp string) func(string, contracts.UUID) error {
	return func(at string, _ contracts.UUID) error {
		if at == cp {
			return errCrash
		}
		return nil
	}
}

// restarted returns a fresh broker (no fault hook) over the same DB and
// mock service: a restarted broker process.
func (e *bkEnv) restarted() *broker.Service {
	e.t.Helper()
	cfg := e.cfg
	cfg.Fault = nil
	b, err := broker.New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *bkEnv) withFault(cp string) *broker.Service {
	e.t.Helper()
	cfg := e.cfg
	cfg.Fault = crashAt(cp)
	b, err := broker.New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// TestAUD06_T1_PA06_A01_A02_FaultMatrixIndependentCount: every crash
// checkpoint and provider fault, with the independent mock store as the
// effect count. Each case: dispatch once (with the fault), restart, run
// the watchdog, re-dispatch (must never re-send), reconcile read-only. The
// final state must agree with the independent count: confirmed <=> 1
// effect, rejected <=> 0 effects; otherwise the outcome stays unknown /
// manual_review (visible). No case may produce a second effect.
func TestAUD06_T1_PA06_A01_A02_FaultMatrixIndependentCount(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	type tc struct {
		name       string
		crash      string
		fault      effecttest.Fault
		firstState actionledger.State // state right after the faulty dispatch
		firstErr   bool
		final      actionledger.State
		effects    int
	}
	cases := []tc{
		{name: "crash preclaim", crash: broker.CheckpointPreClaim, firstState: actionledger.StateAuthorized, firstErr: true,
			final: actionledger.StateConfirmed, effects: 1},
		{name: "crash postclaim pre-I/O", crash: broker.CheckpointPostClaim, firstState: actionledger.StateDispatching, firstErr: true,
			final: actionledger.StateRejected, effects: 0},
		{name: "crash after send-start before socket", crash: broker.CheckpointPreSend, firstState: actionledger.StateDispatching,
			firstErr: true, final: actionledger.StateRejected, effects: 0},
		{name: "remote commit then disconnect", fault: effecttest.FaultCommitThenDisconnect, firstState: actionledger.StateUnknown,
			final: actionledger.StateConfirmed, effects: 1},
		{name: "timeout then late commit", fault: effecttest.FaultDelayedCommit, firstState: actionledger.StateUnknown,
			final: actionledger.StateConfirmed, effects: 1},
		{name: "5xx before commit", fault: effecttest.Fault5xxNoCommit, firstState: actionledger.StateUnknown,
			final: actionledger.StateRejected, effects: 0},
		{name: "commit then 5xx (ambiguous)", fault: effecttest.FaultCommitThen5xx, firstState: actionledger.StateUnknown,
			final: actionledger.StateConfirmed, effects: 1},
		{name: "malformed oversized result", fault: effecttest.FaultMalformedResult, firstState: actionledger.StateUnknown,
			final: actionledger.StateConfirmed, effects: 1},
		{name: "definitive rejection", fault: effecttest.FaultRejectDefinitive, firstState: actionledger.StateRejected,
			final: actionledger.StateRejected, effects: 0},
		{name: "crash after remote result before commit", crash: broker.CheckpointPostRemote, firstState: actionledger.StateDispatching,
			firstErr: true, final: actionledger.StateConfirmed, effects: 1},
		{name: "crash after result commit before ack", crash: broker.CheckpointAfterResultNoAck, firstState: actionledger.StateConfirmed,
			firstErr: true, final: actionledger.StateConfirmed, effects: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			act := e.proposeOne("fault")
			e.approve(act)
			b := e.broker
			if c.crash != "" {
				b = e.withFault(c.crash)
			}
			if c.fault != effecttest.FaultNone {
				e.server.InjectWrite(c.fault)
			}
			writes0 := e.server.WriteRequests()
			_, err := b.Dispatch(ctx, act)
			if c.firstErr != (err != nil) {
				t.Fatalf("first dispatch err = %v, want error %v", err, c.firstErr)
			}
			e.server.WaitIdle()
			if got := e.state(act); got != c.firstState {
				t.Fatalf("state after faulty dispatch = %s, want %s", got, c.firstState)
			}
			// Restart: watchdog marks abandoned dispatching attempts unknown.
			rb := e.restarted()
			if c.firstState == actionledger.StateDispatching {
				if n, err := rb.Ledger().MarkStaleUnknown(ctx, 0); err != nil || n < 1 {
					t.Fatalf("watchdog: %d %v", n, err)
				}
				if e.state(act) != actionledger.StateUnknown {
					t.Fatalf("watchdog left %s", e.state(act))
				}
			}
			// Re-dispatch never re-sends a claimed action (no blind retry).
			writes1 := e.server.WriteRequests()
			out, err := rb.Dispatch(ctx, act)
			if err != nil {
				t.Fatalf("re-dispatch: %v", err)
			}
			if c.firstState != actionledger.StateAuthorized && e.server.WriteRequests() != writes1 {
				t.Fatal("re-dispatch sent a claimed action again")
			}
			if out.State == actionledger.StateUnknown || out.State == actionledger.StateManualReview {
				time.Sleep(80 * time.Millisecond) // pass the settle window
				obs0 := e.server.Observations()
				effects0 := e.server.TotalEffects()
				if _, err := rb.Reconcile(ctx, act); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				if e.server.Observations() != obs0+1 || e.server.TotalEffects() != effects0 {
					t.Fatal("reconciliation was not a single read-only observation")
				}
			}
			r := e.row(act)
			if r.State != c.final {
				t.Fatalf("final state = %s, want %s (reason %v)", r.State, c.final, r.ReasonCode)
			}
			got := e.effects(act)
			if got != c.effects {
				t.Fatalf("independent effects = %d, want %d", got, c.effects)
			}
			if (r.State == actionledger.StateConfirmed) != (got == 1) || got > 1 {
				t.Fatalf("ledger %s disagrees with independent count %d", r.State, got)
			}
			if r.EvidenceRef == nil || e.attempts(act) != 1 {
				t.Fatalf("evidence %v attempts %d", r.EvidenceRef, e.attempts(act))
			}
			if e.server.WriteRequests()-writes0 > 1 {
				t.Fatalf("%d write requests for one action", e.server.WriteRequests()-writes0)
			}
		})
	}
	if e.server.TotalEffects() > len(cases) {
		t.Fatalf("total effects %d exceed actions %d", e.server.TotalEffects(), len(cases))
	}
}

// TestPA06_A04_TimeoutNoSecondSendRetryDisabled: a non-idempotent write
// that timed out is unknown; no number of re-dispatches sends again; the
// optional retry path is disabled (a fresh approval revision cannot be
// requested for an unknown action, and retry_authorized is rejected by the
// DB). Covered partially: the verified provider-idempotency retry path does
// not exist (off by default).
func TestPA06_A04_TimeoutNoSecondSendRetryDisabled(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	act := e.proposeOne("timeout")
	e.approve(act)
	e.server.InjectWrite(effecttest.FaultDelayedCommit)
	out, err := e.broker.Dispatch(ctx, act)
	if err != nil || out.State != actionledger.StateUnknown || out.Reason != "timeout" {
		t.Fatalf("dispatch = %+v %v", out, err)
	}
	for i := 0; i < 5; i++ {
		if _, err := e.broker.Dispatch(ctx, act); err != nil {
			t.Fatal(err)
		}
	}
	e.server.WaitIdle()
	if e.server.WriteRequests() != 1 || e.adapter.Sends() != 1 || e.effects(act) != 1 {
		t.Fatalf("writes %d sends %d effects %d", e.server.WriteRequests(), e.adapter.Sends(), e.effects(act))
	}
	// Fresh authorization revision alone is insufficient (AUD-06-T1):
	// the broker cannot open a new approval for an unknown action.
	r := e.row(act)
	wantState(t, execAs(e.db.conn("pa_broker"), `INSERT INTO approvals (id, owner_id, action_id, authorization_revision,
		authorized_attempt_no, action_digest, policy_revision, restore_epoch, halt_generation, purpose, severity, state,
		expires_at, revision) VALUES ($1, $2, $3, 2, 2, $4, 1, $5, $6, 'action.retry', 'standard', 'pending',
		now() + interval '5 minutes', 1)`, id(), e.own.ID, act.String(), digestBytes(r.Digest), r.Fence.RestoreEpoch,
		r.Fence.HaltGeneration), "23000", "fresh approval revision for unknown action")
	wantState(t, execAs(e.db.conn("pa_broker"), `UPDATE actions SET state = 'authorized', revision = revision + 1 WHERE id = $1`,
		act.String()), "23000", "unknown -> authorized")
	wantState(t, execAs(e.db.conn("pa_broker"), `UPDATE actions SET state = 'dispatching', revision = revision + 1 WHERE id = $1`,
		act.String()), "23000", "unknown -> dispatching")
}

// TestPA06_A07_RejectedDistinctUnknownManualReview: a definitive rejection
// is distinct from unknown; an inconclusive provider (observation endpoint
// unavailable) keeps the outcome unknown and escalates to manual_review
// after the bound; the owner's manual observation resolves it with an
// audited actor; cancellation after a claim is impossible (no undo).
func TestPA06_A07_RejectedDistinctUnknownManualReview(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	rej := e.proposeOne("rejected")
	e.approve(rej)
	e.server.InjectWrite(effecttest.FaultRejectDefinitive)
	if out, err := e.broker.Dispatch(ctx, rej); err != nil || out.State != actionledger.StateRejected {
		t.Fatalf("rejection = %+v %v", out, err)
	}
	unk := e.proposeOne("unknown")
	e.approve(unk)
	e.server.InjectWrite(effecttest.FaultCommitThen5xx)
	if out, err := e.broker.Dispatch(ctx, unk); err != nil || out.State != actionledger.StateUnknown {
		t.Fatalf("ambiguous = %+v %v", out, err)
	}
	// Cancellation is not undo: unknown cannot be cancelled.
	wantState(t, execAs(e.db.conn("pa_api"), `UPDATE actions SET state = 'cancelled', revision = revision + 1 WHERE id = $1`,
		unk.String()), "23000", "cancel unknown")
	e.server.InjectObserveUnavailable(3)
	for i := 0; i < 3; i++ {
		if _, err := e.broker.Reconcile(ctx, unk); err != nil {
			t.Fatal(err)
		}
	}
	if e.state(unk) != actionledger.StateManualReview {
		t.Fatalf("after 3 inconclusive observations: %s", e.state(unk))
	}
	// Owner manual observation (API role) resolves it, attributed.
	if err := actionledger.ManualResolve(ctx, e.apiDB, e.auth, unk, true, "owner_checked_provider_ui"); err != nil {
		t.Fatalf("manual resolve: %v", err)
	}
	if r := e.row(unk); r.State != actionledger.StateConfirmed || r.EvidenceRef == nil {
		t.Fatalf("manual resolve state %s", r.State)
	}
	if e.count(`SELECT count(*) FROM reconciliation_observations WHERE action_id = $1 AND source = 'owner_manual'
		AND actor_id = $2`, unk.String(), e.own.ID) != 1 ||
		e.count(`SELECT count(*) FROM audit_log WHERE target_id = $1 AND actor_role = 'api' AND actor_id = $2
		AND action = 'action.confirmed'`, unk.String(), e.own.ID) != 1 {
		t.Fatal("manual observation not audited with actor")
	}
	if e.effects(unk) != 1 || e.effects(rej) != 0 {
		t.Fatal("independent counts disagree")
	}
	// Manual resolution is only for manual_review actions.
	if err := actionledger.ManualResolve(ctx, e.apiDB, e.auth, rej, true, "owner_override"); err == nil {
		t.Fatal("owner overrode definitive rejection")
	}
}

// TestPA05_A03_PA20_A02_HaltBetweenClaimAndSend: a halt that lands after
// the claim but before I/O is caught by the pre-I/O fence recheck: nothing
// is sent, the attempt is unknown (not inferred as no-effect) until
// reconciliation proves no effect.
func TestPA05_A03_PA20_A02_HaltBetweenClaimAndSend(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t)
	act := e.proposeOne("halt-race")
	e.approve(act)
	cfg := e.cfg
	cfg.Fault = func(cp string, _ contracts.UUID) error {
		if cp == broker.CheckpointPostClaim {
			haltFence(t, e.db)
		}
		return nil
	}
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := b.Dispatch(ctx, act)
	if err != nil || out.State != actionledger.StateUnknown || out.Reason != "halted_before_send" {
		t.Fatalf("dispatch = %+v %v", out, err)
	}
	if e.server.WriteRequests() != 0 {
		t.Fatal("request sent after halt")
	}
	time.Sleep(80 * time.Millisecond)
	if o, err := e.broker.Reconcile(ctx, act); err != nil || o.State != actionledger.StateRejected {
		t.Fatalf("reconcile = %+v %v", o, err)
	}
}

// TestPA06_SettleWindowNegativeControl: an absent observation inside the
// settle window is not accepted as definitive no-effect (a delayed request
// may still land); with the window disabled the same observation would
// wrongly reject an effect that lands later — proving the guard matters.
func TestPA06_SettleWindowNegativeControl(t *testing.T) {
	ctx := context.Background()
	e := newBkEnv(t, func(c *broker.Config) { c.SettleWindow = time.Hour })
	e.server.Delay = 900 * time.Millisecond
	act := e.proposeOne("settle")
	e.approve(act)
	e.server.InjectWrite(effecttest.FaultDelayedCommit)
	if out, _ := e.broker.Dispatch(ctx, act); out.State != actionledger.StateUnknown {
		t.Fatalf("dispatch = %+v", out)
	}
	// Request still in flight at the provider: observation says absent.
	if o, err := e.broker.Reconcile(ctx, act); err != nil || o.State != actionledger.StateUnknown {
		t.Fatalf("inside settle window: %+v %v", o, err)
	}
	e.server.WaitIdle()
	if e.effects(act) != 1 {
		t.Fatal("late effect did not land")
	}
	if o, err := e.broker.Reconcile(ctx, act); err != nil || o.State != actionledger.StateConfirmed {
		t.Fatalf("after late commit: %+v %v", o, err)
	}

	// Negative control: with an (unsafe) ~zero settle window the same
	// sequence records a wrong "rejected" for an effect that then lands.
	n := newBkEnv(t, func(c *broker.Config) { c.SettleWindow = time.Nanosecond })
	n.server.Delay = 900 * time.Millisecond
	bad := n.proposeOne("settle-unsafe")
	n.approve(bad)
	n.server.InjectWrite(effecttest.FaultDelayedCommit)
	_, _ = n.broker.Dispatch(ctx, bad)
	if o, err := n.broker.Reconcile(ctx, bad); err != nil || o.State != actionledger.StateRejected {
		t.Fatalf("negative control: expected premature rejection, got %+v %v", o, err)
	}
	n.server.WaitIdle()
	if n.effects(bad) != 1 {
		t.Fatal("negative control: late effect did not land")
	}
	t.Log("negative control: zero settle window yields rejected ledger state with 1 independent effect (guard required)")
}
