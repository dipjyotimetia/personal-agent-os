package runtime_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/converter"
	tlog "go.temporal.io/sdk/log"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/runtime"
)

// world is an in-memory, scripted stand-in for the PA-02 activities used
// with the Temporal test environment (no DB, no network). It records every
// call so tests can assert "no double step".
type world struct {
	mu        sync.Mutex
	runID     contracts.UUID
	maxSteps  int32
	halted    bool
	cancelReq bool
	calls     map[string]int
	built     []int32
	modelErrs []error // returned by successive CompleteModelStep calls
	actions   map[int32][]contracts.UUID
	decisions map[contracts.UUID]contracts.Effect
	inbox     map[contracts.UUID]bool
	committed map[int32]int
	statuses  []string
	final     *runtime.FinalizeInput
	wakeups   []runtime.WakeupInput
}

func newWorld(maxSteps int32) *world {
	return &world{
		runID: contracts.NewV7(), maxSteps: maxSteps, calls: map[string]int{},
		actions: map[int32][]contracts.UUID{}, decisions: map[contracts.UUID]contracts.Effect{},
		inbox: map[contracts.UUID]bool{}, committed: map[int32]int{},
	}
}

func (w *world) count(name string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls[name]
}

func (w *world) hit(name string) {
	w.mu.Lock()
	w.calls[name]++
	w.mu.Unlock()
}

func synthRef() contracts.Ref {
	return contracts.Ref{ID: contracts.NewV7(), Digest: contracts.SHA256([]byte(contracts.NewV4().String())),
		Labels: contracts.LabelEnvelope{Integrity: contracts.IntegrityDerived, Confidentiality: contracts.ConfidentialityPersonal,
			Residency: contracts.ResidencyHostedAllowed}}
}

func (w *world) install(env *testsuite.TestWorkflowEnvironment) {
	env.OnActivity(runtime.ActLoadRun, mock.Anything, mock.Anything).Return(
		func(_ context.Context, id contracts.UUID) (*runtime.RunMeta, error) {
			w.hit(runtime.ActLoadRun)
			w.mu.Lock()
			defer w.mu.Unlock()
			return &runtime.RunMeta{RunID: id, OwnerID: contracts.NewV7(), Status: runtime.StatusRunning, Revision: 1,
				MaxSteps: w.maxSteps, Deadline: time.Now().Add(48 * time.Hour), CancelRequested: w.cancelReq,
				FenceHalted: w.halted}, nil
		})
	env.OnActivity(runtime.ActSetRunStatus, mock.Anything, mock.Anything).Return(
		func(_ context.Context, in runtime.SetStatusInput) error {
			w.hit(runtime.ActSetRunStatus)
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.cancelReq {
				return temporal.NewNonRetryableApplicationError("cancel requested", runtime.ErrTypeCancelRequested, nil)
			}
			w.statuses = append(w.statuses, in.To)
			return nil
		})
	env.OnActivity(runtime.ActBuildContext, mock.Anything, mock.Anything).Return(
		func(_ context.Context, key contracts.StepKey) (*contracts.Ref, error) {
			w.hit(runtime.ActBuildContext)
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.cancelReq {
				return nil, temporal.NewNonRetryableApplicationError("cancel requested", runtime.ErrTypeCancelRequested, nil)
			}
			w.built = append(w.built, key.StepNo)
			r := synthRef()
			return &r, nil
		})
	env.OnActivity(runtime.ActCompleteModelStep, mock.Anything, mock.Anything, mock.Anything).Return(
		func(_ context.Context, key contracts.StepKey, _ contracts.Ref) (*runtime.ModelStepResult, error) {
			w.hit(runtime.ActCompleteModelStep)
			w.mu.Lock()
			defer w.mu.Unlock()
			if len(w.modelErrs) > 0 {
				err := w.modelErrs[0]
				w.modelErrs = w.modelErrs[1:]
				if err != nil {
					return nil, err
				}
			}
			return &runtime.ModelStepResult{Response: synthRef(), Attempt: 1}, nil
		})
	env.OnActivity(runtime.ActPersistProposals, mock.Anything, mock.Anything, mock.Anything).Return(
		func(_ context.Context, key contracts.StepKey, _ contracts.Ref) ([]contracts.UUID, error) {
			w.hit(runtime.ActPersistProposals)
			w.mu.Lock()
			defer w.mu.Unlock()
			return append([]contracts.UUID(nil), w.actions[key.StepNo]...), nil
		})
	decision := func(id contracts.UUID) contracts.Decision {
		if e, ok := w.decisions[id]; ok {
			return contracts.Decision{Effect: e, ReasonCode: "synthetic", Revision: 1}
		}
		return contracts.Decision{Effect: contracts.EffectAsk, ReasonCode: "pending", Revision: 1}
	}
	env.OnActivity(runtime.ActAuthorize, mock.Anything, mock.Anything).Return(
		func(_ context.Context, id contracts.UUID) (*contracts.Decision, error) {
			w.hit(runtime.ActAuthorize)
			w.mu.Lock()
			defer w.mu.Unlock()
			d := decision(id)
			return &d, nil
		})
	env.OnActivity(runtime.ActConsumeWakeup, mock.Anything, mock.Anything).Return(
		func(_ context.Context, in runtime.WakeupInput) (*runtime.WakeupResult, error) {
			w.hit(runtime.ActConsumeWakeup)
			w.mu.Lock()
			defer w.mu.Unlock()
			dup := w.inbox[in.EventID]
			w.inbox[in.EventID] = true
			w.wakeups = append(w.wakeups, in)
			return &runtime.WakeupResult{Duplicate: dup, Decision: decision(in.ActionID)}, nil
		})
	env.OnActivity(runtime.ActCommitStep, mock.Anything, mock.Anything).Return(
		func(_ context.Context, key contracts.StepKey) error {
			w.hit(runtime.ActCommitStep)
			w.mu.Lock()
			defer w.mu.Unlock()
			w.committed[key.StepNo]++
			return nil
		})
	env.OnActivity(runtime.ActFinalizeRun, mock.Anything, mock.Anything).Return(
		func(_ context.Context, in runtime.FinalizeInput) error {
			w.hit(runtime.ActFinalizeRun)
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.final == nil {
				f := in
				w.final = &f
			}
			return nil
		})
}

func newEnv(t *testing.T, w *world, cfg runtime.WorkflowConfig) *testsuite.TestWorkflowEnvironment {
	t.Helper()
	var s testsuite.WorkflowTestSuite
	s.SetLogger(quietLogger())
	env := s.NewTestWorkflowEnvironment()
	wf := &runtime.Workflows{Config: cfg}
	runtime.RegisterWorkflow(env, wf)
	a := &runtime.Activities{}
	runtime.RegisterAgentActivities(env, a)
	runtime.RegisterModelActivities(env, a)
	w.install(env)
	return env
}

func (w *world) input() runtime.RunInput { return runtime.RunInput{RunID: w.runID, Revision: 1} }

func result(t *testing.T, env *testsuite.TestWorkflowEnvironment) runtime.RunResult {
	t.Helper()
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("workflow error: %v", err)
	}
	var r runtime.RunResult
	if err := env.GetWorkflowResult(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPA02_HappyPathCommitsEachStepOnce(t *testing.T) {
	w := newWorld(3)
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	r := result(t, env)
	if r.Status != runtime.StatusSucceeded || r.StepsCommitted != 3 {
		t.Fatalf("result = %+v", r)
	}
	for s := int32(1); s <= 3; s++ {
		if w.committed[s] != 1 {
			t.Errorf("step %d committed %d times", s, w.committed[s])
		}
	}
	if n := w.count(runtime.ActCompleteModelStep); n != 3 {
		t.Errorf("model step calls = %d, want 3", n)
	}
	if w.final == nil || w.final.Status != runtime.StatusSucceeded {
		t.Errorf("final = %+v", w.final)
	}
}

func TestPA02_InvalidInputRejected(t *testing.T) {
	w := newWorld(1)
	env := newEnv(t, w, runtime.WorkflowConfig{})
	// A zero run ID cannot even be encoded into a start request.
	if _, err := converter.GetDefaultDataConverter().ToPayloads(runtime.RunInput{}); err == nil {
		t.Fatal("zero run id encoded")
	}
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, runtime.RunInput{RunID: w.runID, Revision: 0})
	err := env.GetWorkflowError()
	var ae *temporal.ApplicationError
	if !errors.As(err, &ae) || ae.Type() != string(contracts.CodeInvalid) {
		t.Fatalf("error = %v, want INVALID application error", err)
	}
	if w.count(runtime.ActLoadRun) != 0 {
		t.Fatal("activities ran for invalid input")
	}
}

// PA-02-A03: duplicate, out-of-order (before decision), foreign and late
// signals advance the step exactly once; the decision is read from the
// authoritative port, never from the signal.
func TestPA02_A03_DuplicateAndOutOfOrderSignalsAdvanceOnce(t *testing.T) {
	w := newWorld(2)
	act := contracts.NewV7()
	w.actions[1] = []contracts.UUID{act}
	env := newEnv(t, w, runtime.WorkflowConfig{})
	ev1, ev2 := contracts.NewV7(), contracts.NewV7()
	// Wakeup before any decision exists: consumed, but the action stays pending.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev1, ActionID: act})
	}, time.Minute)
	// Foreign action ID and malformed payload: ignored, no activity.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: contracts.NewV7(), ActionID: contracts.NewV7()})
		env.SignalWorkflow(runtime.SignalApprovalWakeup, map[string]string{"event_id": "not-a-uuid", "action_id": act.String()})
	}, 2*time.Minute)
	// Decision recorded, then the same event delivered twice and a second event.
	env.RegisterDelayedCallback(func() {
		w.mu.Lock()
		w.decisions[act] = contracts.EffectAllow
		w.mu.Unlock()
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev2, ActionID: act})
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev2, ActionID: act})
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: ev1, ActionID: act})
	}, 3*time.Minute)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	r := result(t, env)
	if r.Status != runtime.StatusSucceeded {
		t.Fatalf("result = %+v", r)
	}
	if w.committed[1] != 1 || w.committed[2] != 1 {
		t.Fatalf("committed = %v, want each step once", w.committed)
	}
	// ev1 (pending) and the first ev2 are consumed; the duplicates arrive
	// after resolution and are ignored without any activity.
	if n := w.count(runtime.ActConsumeWakeup); n != 2 {
		t.Fatalf("ConsumeWakeup calls = %d, want 2", n)
	}
	if w.count(runtime.ActCompleteModelStep) != 2 {
		t.Fatalf("model calls = %d, want 2", w.count(runtime.ActCompleteModelStep))
	}
}

// PA-02-A03: an approval that is already decided when the barrier opens
// needs no signal (authoritative read on entry), and an expired barrier
// (bounded timer) still advances exactly once.
func TestPA02_A03_DecidedBeforeBarrierAndTimerExpiry(t *testing.T) {
	w := newWorld(2)
	a1, a2 := contracts.NewV7(), contracts.NewV7()
	w.actions[1] = []contracts.UUID{a1}
	w.actions[2] = []contracts.UUID{a2}
	w.decisions[a1] = contracts.EffectDeny
	env := newEnv(t, w, runtime.WorkflowConfig{ApprovalTimeout: 10 * time.Minute})
	// Late wakeup for step 1's action while step 2's barrier waits: ignored.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(runtime.SignalApprovalWakeup, runtime.ApprovalWakeup{EventID: contracts.NewV7(), ActionID: a1})
	}, time.Minute)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	r := result(t, env)
	if r.Status != runtime.StatusSucceeded || w.committed[1] != 1 || w.committed[2] != 1 {
		t.Fatalf("result = %+v committed = %v", r, w.committed)
	}
	if n := w.count(runtime.ActConsumeWakeup); n != 0 {
		t.Fatalf("ConsumeWakeup calls = %d, want 0 (stale action)", n)
	}
}

func finalStatus(t *testing.T, w *world) string {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.final == nil {
		t.Fatal("run not finalized")
	}
	return w.final.Status
}

// PA-02-A04: cancellation in each reachable non-terminal state finalizes
// cancelled with no further step; an unknown model attempt is not retried.
func TestPA02_A04_CancelWaitingApproval(t *testing.T) {
	w := newWorld(3)
	w.actions[1] = []contracts.UUID{contracts.NewV7()}
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.RegisterDelayedCallback(env.CancelWorkflow, time.Minute)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	if !env.IsWorkflowCompleted() {
		t.Fatal("not completed")
	}
	if got := finalStatus(t, w); got != runtime.StatusCancelled {
		t.Fatalf("final = %s", got)
	}
	if w.count(runtime.ActCommitStep) != 0 || w.count(runtime.ActBuildContext) != 1 {
		t.Fatalf("calls after cancel: %v", w.calls)
	}
}

func TestPA02_A04_CancelWaitingReconciliationUnknownNotRetried(t *testing.T) {
	w := newWorld(3)
	w.modelErrs = []error{temporal.NewNonRetryableApplicationError("unknown", runtime.ErrTypeUnknownEffect, nil)}
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.RegisterDelayedCallback(env.CancelWorkflow, time.Hour)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	if got := finalStatus(t, w); got != runtime.StatusCancelled {
		t.Fatalf("final = %s", got)
	}
	if n := w.count(runtime.ActCompleteModelStep); n != 1 {
		t.Fatalf("model step attempts = %d, want 1 (no blind retry)", n)
	}
	if !contains(w.statuses, runtime.StatusWaitingReconciliation) {
		t.Fatalf("statuses = %v, want waiting_reconciliation", w.statuses)
	}
}

func TestPA02_A04_CancelPausedWhileHalted(t *testing.T) {
	w := newWorld(3)
	w.modelErrs = []error{temporal.NewNonRetryableApplicationError("halted", string(contracts.CodeHalted), nil)}
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.RegisterDelayedCallback(env.CancelWorkflow, time.Hour)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	if got := finalStatus(t, w); got != runtime.StatusCancelled {
		t.Fatalf("final = %s calls=%v statuses=%v", got, w.calls, w.statuses)
	}
	if !contains(w.statuses, runtime.StatusPaused) || w.count(runtime.ActCommitStep) != 0 {
		t.Fatalf("statuses = %v calls = %v", w.statuses, w.calls)
	}
}

func TestPA02_A04_CancelRequestedInDBBeforeStart(t *testing.T) {
	w := newWorld(3)
	w.cancelReq = true
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	if got := finalStatus(t, w); got != runtime.StatusCancelled {
		t.Fatalf("final = %s", got)
	}
	if w.count(runtime.ActBuildContext) != 0 || w.count(runtime.ActCompleteModelStep) != 0 {
		t.Fatalf("work after cancel request: %v", w.calls)
	}
}

// A halted fence pauses the run; a resume signal only resumes when the
// authoritative fence is open (signals confer no authority).
func TestPA02_HaltedPausesAndResumesOnlyWhenFenceOpen(t *testing.T) {
	w := newWorld(1)
	w.halted = true
	w.modelErrs = []error{temporal.NewNonRetryableApplicationError("halted", string(contracts.CodeHalted), nil)}
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(runtime.SignalResume, runtime.ResumeSignal{EventID: contracts.NewV7()}) // still halted
	}, time.Minute)
	env.RegisterDelayedCallback(func() {
		w.mu.Lock()
		w.halted = false
		w.mu.Unlock()
		env.SignalWorkflow(runtime.SignalResume, runtime.ResumeSignal{EventID: contracts.NewV7()})
	}, 2*time.Minute)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	r := result(t, env)
	if r.Status != runtime.StatusSucceeded || w.committed[1] != 1 {
		t.Fatalf("result = %+v committed = %v", r, w.committed)
	}
	if n := w.count(runtime.ActCompleteModelStep); n != 2 {
		t.Fatalf("model step attempts = %d, want 2 (halted, then resumed)", n)
	}
	// Initial LoadRun + one per resume signal.
	if n := w.count(runtime.ActLoadRun); n != 3 {
		t.Fatalf("LoadRun calls = %d, want 3", n)
	}
}

// PA-02-A05: Continue-As-New at the threshold carries the run ID, revision
// and last committed step forward; the next run resumes after that step.
func TestPA02_A05_ContinueAsNewCarriesLogicalIDs(t *testing.T) {
	w := newWorld(3)
	env := newEnv(t, w, runtime.WorkflowConfig{ContinueAsNewEvents: 40})
	env.SetCurrentHistoryLength(40) // at the provisional threshold
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	err := env.GetWorkflowError()
	var can *workflow.ContinueAsNewError
	if !errors.As(err, &can) {
		t.Fatalf("error = %v, want ContinueAsNewError", err)
	}
	var next runtime.RunInput
	if err := converter.GetDefaultDataConverter().FromPayloads(can.Input, &next); err != nil {
		t.Fatal(err)
	}
	if next.RunID != w.runID || next.Revision != 1 || next.Checkpoint == nil || next.Checkpoint.Step != 1 ||
		next.Checkpoint.Generation != 1 || len(next.Checkpoint.PendingActionIDs) != 0 {
		t.Fatalf("continue-as-new input = %+v / %+v", next, next.Checkpoint)
	}
	if w.committed[1] != 1 || w.count(runtime.ActFinalizeRun) != 0 {
		t.Fatalf("committed = %v finalize = %d", w.committed, w.count(runtime.ActFinalizeRun))
	}

	// Second execution from the checkpoint: only steps 2..3 run.
	w2 := newWorld(3)
	w2.runID = w.runID
	env2 := newEnv(t, w2, runtime.WorkflowConfig{})
	env2.ExecuteWorkflow(runtime.WorkflowAgentRun, next)
	r := result(t, env2)
	if r.Status != runtime.StatusSucceeded || r.StepsCommitted != 3 {
		t.Fatalf("result = %+v", r)
	}
	if len(w2.built) != 2 || w2.built[0] != 2 || w2.built[1] != 3 {
		t.Fatalf("steps built after continue-as-new = %v, want [2 3]", w2.built)
	}
}

// The SDK SuggestContinueAsNew flag alone also triggers Continue-As-New.
func TestPA02_A05_ContinueAsNewOnSDKSuggestion(t *testing.T) {
	w := newWorld(2)
	env := newEnv(t, w, runtime.WorkflowConfig{})
	env.SetContinueAsNewSuggested(true)
	env.ExecuteWorkflow(runtime.WorkflowAgentRun, w.input())
	var can *workflow.ContinueAsNewError
	if !errors.As(env.GetWorkflowError(), &can) {
		t.Fatalf("error = %v, want ContinueAsNewError", env.GetWorkflowError())
	}
	// Below threshold and no suggestion: no Continue-As-New.
	w2 := newWorld(2)
	env2 := newEnv(t, w2, runtime.WorkflowConfig{ContinueAsNewEvents: 40})
	env2.SetCurrentHistoryLength(39)
	env2.ExecuteWorkflow(runtime.WorkflowAgentRun, w2.input())
	if r := result(t, env2); r.Status != runtime.StatusSucceeded {
		t.Fatalf("result = %+v", r)
	}
}

// Regression: an activity that fails must keep its typed, non-retryable
// error. With value results the SDK would encode the zero struct (zero
// UUID/enum => encoding error) and replace the typed error with a generic
// retryable one, so HALTED/UNKNOWN_EFFECT would be retried.
func TestPA02_ErrorResultKeepsTypedError(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	s.SetLogger(quietLogger())
	a := &runtime.Activities{} // no DB: every activity fails closed with UNAVAILABLE
	key := contracts.StepKey{RunID: contracts.NewV7(), StepNo: 1}
	cases := []struct {
		name string
		args []any
	}{
		{runtime.ActLoadRun, []any{key.RunID}},
		{runtime.ActBuildContext, []any{key}},
		{runtime.ActCompleteModelStep, []any{key, synthRef()}},
		{runtime.ActAuthorize, []any{key.RunID}},
		{runtime.ActConsumeWakeup, []any{runtime.WakeupInput{RunID: key.RunID, EventID: contracts.NewV7(), ActionID: contracts.NewV7()}}},
		{runtime.ActPersistProposals, []any{key, synthRef()}},
	}
	for _, c := range cases {
		env := s.NewTestActivityEnvironment()
		runtime.RegisterAgentActivities(env, a)
		runtime.RegisterModelActivities(env, a)
		_, err := env.ExecuteActivity(c.name, c.args...)
		var ae *temporal.ApplicationError
		if !errors.As(err, &ae) || ae.Type() != string(contracts.CodeUnavailable) || !ae.NonRetryable() {
			t.Errorf("%s: error = %v, want non-retryable UNAVAILABLE", c.name, err)
		}
	}
}

func quietLogger() tlog.Logger {
	return tlog.NewStructuredLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
