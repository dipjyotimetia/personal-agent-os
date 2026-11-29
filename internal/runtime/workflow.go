package runtime

import (
	"errors"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// WorkflowConfig holds worker-wide workflow settings. It is not part of the
// workflow input; changing it does not change the command sequence of
// existing histories (timeouts and timer durations are not compared by
// replay), but ContinueAsNewEvents changes when Continue-As-New happens and
// must only be lowered/raised together with a replay check.
type WorkflowConfig struct {
	// ModelTaskQueue receives CompleteModelStep (default model-activity-v1).
	ModelTaskQueue string
	// ActivityTimeout is the start-to-close timeout of DB activities (default 30s).
	ActivityTimeout time.Duration
	// ModelStartToClose / ModelScheduleToClose bound model attempts
	// (PA-02 proposed 120s / 5m).
	ModelStartToClose    time.Duration
	ModelScheduleToClose time.Duration
	// ModelMaxAttempts bounds Temporal attempts of CompleteModelStep
	// (default 3). Attempts re-enter the idempotent claim, never resend.
	ModelMaxAttempts int32
	// ApprovalTimeout bounds one approval barrier (default 30m background).
	ApprovalTimeout time.Duration
	// ContinueAsNewEvents is the provisional history-length threshold
	// (default 10000); the SDK suggestion is honoured too.
	ContinueAsNewEvents int
}

func (c WorkflowConfig) withDefaults() WorkflowConfig {
	if c.ModelTaskQueue == "" {
		c.ModelTaskQueue = TaskQueueModelActivity
	}
	if c.ActivityTimeout <= 0 {
		c.ActivityTimeout = 30 * time.Second
	}
	if c.ModelStartToClose <= 0 {
		c.ModelStartToClose = 120 * time.Second
	}
	if c.ModelScheduleToClose <= 0 {
		c.ModelScheduleToClose = 5 * time.Minute
	}
	if c.ModelMaxAttempts <= 0 {
		c.ModelMaxAttempts = 3
	}
	if c.ApprovalTimeout <= 0 {
		c.ApprovalTimeout = 30 * time.Minute
	}
	if c.ContinueAsNewEvents <= 0 {
		c.ContinueAsNewEvents = 10000
	}
	return c
}

// Workflows hosts the AgentRun workflow.
type Workflows struct {
	Config WorkflowConfig
}

// nonRetryable lists activity error types that must never be retried by
// Temporal; they are decisions or durable outcomes, not transient faults.
var nonRetryable = []string{
	string(contracts.CodeInvalid), string(contracts.CodeForbidden), string(contracts.CodeNotFound),
	string(contracts.CodeConflict), string(contracts.CodeHalted), string(contracts.CodeExpired),
	ErrTypeUnknownEffect, ErrTypeCancelRequested,
}

type run struct {
	cfg      WorkflowConfig
	ctx      workflow.Context
	in       RunInput
	meta     RunMeta
	wake     workflow.ReceiveChannel
	resume   workflow.ReceiveChannel
	gen      int32
	lastStep int32
}

func (r *run) dbCtx() workflow.Context {
	return workflow.WithActivityOptions(r.ctx, workflow.ActivityOptions{
		StartToCloseTimeout: r.cfg.ActivityTimeout,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: time.Minute,
			MaximumAttempts:        0, // idempotent DB projection: retry until the DB is back
			NonRetryableErrorTypes: nonRetryable,
		},
	})
}

func (r *run) modelCtx() workflow.Context {
	return workflow.WithActivityOptions(r.ctx, workflow.ActivityOptions{
		TaskQueue:              r.cfg.ModelTaskQueue,
		StartToCloseTimeout:    r.cfg.ModelStartToClose,
		ScheduleToCloseTimeout: r.cfg.ModelScheduleToClose,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: 30 * time.Second,
			MaximumAttempts:        r.cfg.ModelMaxAttempts,
			NonRetryableErrorTypes: nonRetryable,
		},
	})
}

// finalCtx is used to record the terminal outcome after cancellation.
func (r *run) finalCtx() workflow.Context {
	dc, _ := workflow.NewDisconnectedContext(r.ctx)
	return workflow.WithActivityOptions(dc, workflow.ActivityOptions{
		StartToCloseTimeout: r.cfg.ActivityTimeout,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval: time.Second, BackoffCoefficient: 2, MaximumInterval: time.Minute,
			MaximumAttempts: 0, NonRetryableErrorTypes: nonRetryable,
		},
	})
}

func (r *run) cancelled(err error) bool {
	return r.ctx.Err() != nil || temporal.IsCanceledError(err) || errType(err) == ErrTypeCancelRequested
}

func (r *run) finish(status, reason string) (RunResult, error) {
	ctx := r.dbCtx()
	if status == StatusCancelled || r.ctx.Err() != nil {
		ctx = r.finalCtx()
	}
	err := workflow.ExecuteActivity(ctx, ActFinalizeRun, FinalizeInput{RunID: r.in.RunID, Status: status, Reason: reason}).Get(ctx, nil)
	if errType(err) == ErrTypeCancelRequested && status != StatusCancelled {
		return r.finish(StatusCancelled, ReasonCancelled)
	}
	if errType(err) == string(contracts.CodeConflict) {
		// Terminal outcome is immutable: another path already finalized.
		return RunResult{RunID: r.in.RunID, Status: "already_terminal", Reason: reason, StepsCommitted: r.lastStep}, nil
	}
	if err != nil {
		return RunResult{}, err
	}
	return RunResult{RunID: r.in.RunID, Status: status, Reason: reason, StepsCommitted: r.lastStep}, nil
}

func (r *run) setStatus(from []string, to string) error {
	return workflow.ExecuteActivity(r.dbCtx(), ActSetRunStatus, SetStatusInput{RunID: r.in.RunID, From: from, To: to}).Get(r.ctx, nil)
}

func (r *run) loadRun() error {
	return workflow.ExecuteActivity(r.dbCtx(), ActLoadRun, r.in.RunID).Get(r.ctx, &r.meta)
}

// untilDeadline returns the remaining time before the run deadline (>= 1s).
func (r *run) untilDeadline() time.Duration {
	d := r.meta.Deadline.Sub(workflow.Now(r.ctx))
	return max(d, time.Second)
}

// AgentRun is the root workflow agent/<runUUID> (PA-02). It is
// deterministic: all I/O is in activities, time comes from workflow.Now and
// timers, and only slices (never map iteration) drive command order.
func (w *Workflows) AgentRun(ctx workflow.Context, in RunInput) (RunResult, error) {
	if err := in.Validate(); err != nil {
		return RunResult{}, temporal.NewNonRetryableApplicationError("invalid run input", string(contracts.CodeInvalid), nil)
	}
	r := &run{
		cfg: w.Config.withDefaults(), ctx: ctx, in: in,
		wake:   workflow.GetSignalChannel(ctx, SignalApprovalWakeup),
		resume: workflow.GetSignalChannel(ctx, SignalResume),
		gen:    1,
	}
	if in.Checkpoint != nil {
		r.lastStep, r.gen = in.Checkpoint.Step, in.Checkpoint.Generation+1
	}
	if err := r.loadRun(); err != nil {
		if r.cancelled(err) {
			return r.finish(StatusCancelled, ReasonCancelled)
		}
		return RunResult{}, err
	}
	switch {
	case IsTerminal(r.meta.Status):
		return RunResult{RunID: in.RunID, Status: r.meta.Status, StepsCommitted: r.lastStep}, nil
	case r.meta.CancelRequested:
		return r.finish(StatusCancelled, ReasonCancelled)
	case r.meta.FenceStale:
		return r.finish(StatusFailed, ReasonStaleFence)
	}
	if err := r.setStatus([]string{StatusQueued, StatusRunning}, StatusRunning); err != nil {
		if r.cancelled(err) {
			return r.finish(StatusCancelled, ReasonCancelled)
		}
		return RunResult{}, err
	}
	for step := r.lastStep + 1; step <= r.meta.MaxSteps; step++ {
		res, err := r.step(contracts.StepKey{RunID: in.RunID, StepNo: step})
		if res != nil || err != nil {
			if res == nil {
				return RunResult{}, err
			}
			return *res, err
		}
		r.lastStep = step
		if step < r.meta.MaxSteps && r.shouldContinueAsNew() {
			// Drain buffered signals: they carry no authority and the
			// barrier re-reads authoritative decisions after the restart.
			var w ApprovalWakeup
			for r.wake.ReceiveAsync(&w) {
			}
			var rs ResumeSignal
			for r.resume.ReceiveAsync(&rs) {
			}
			return RunResult{}, workflow.NewContinueAsNewError(ctx, WorkflowAgentRun, RunInput{
				RunID: in.RunID, Revision: in.Revision,
				Checkpoint: &RunCheckpoint{Step: step, State: StatusRunning, Generation: r.gen},
			})
		}
	}
	return r.finish(StatusSucceeded, ReasonCompleted)
}

func (r *run) shouldContinueAsNew() bool {
	info := workflow.GetInfo(r.ctx)
	return info.GetContinueAsNewSuggested() || info.GetCurrentHistoryLength() >= r.cfg.ContinueAsNewEvents
}

// step runs one step. It returns (nil, nil) when the step committed and
// the loop should continue, or a final result.
func (r *run) step(key contracts.StepKey) (*RunResult, error) {
	stop := func(status, reason string) (*RunResult, error) {
		res, err := r.finish(status, reason)
		return &res, err
	}
	for {
		var ctxRef contracts.Ref
		err := workflow.ExecuteActivity(r.dbCtx(), ActBuildContext, key).Get(r.ctx, &ctxRef)
		if err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return stop(StatusFailed, ReasonInvalidState)
		}
		var res ModelStepResult
		err = workflow.ExecuteActivity(r.modelCtx(), ActCompleteModelStep, key, ctxRef).Get(r.ctx, &res)
		switch {
		case err == nil:
		case r.cancelled(err):
			return stop(StatusCancelled, ReasonCancelled)
		case errType(err) == string(contracts.CodeHalted):
			ok, res, err := r.pausedUntilResume()
			if !ok {
				return res, err
			}
			continue // re-enter the guarded claim for the same step
		case errType(err) == string(contracts.CodeForbidden):
			return stop(StatusFailed, ReasonStaleFence)
		default:
			// UNKNOWN_EFFECT, exhausted attempts or timeout: the attempt may
			// have been charged. Never resend; wait for reconciliation.
			return r.waitReconciliation()
		}
		var actions []contracts.UUID
		err = workflow.ExecuteActivity(r.dbCtx(), ActPersistProposals, key, res.Response).Get(r.ctx, &actions)
		if err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return stop(StatusFailed, ReasonInvalidState)
		}
		if len(actions) > 0 {
			if res, err := r.barrier(key, actions); res != nil || err != nil {
				return res, err
			}
		}
		err = workflow.ExecuteActivity(r.dbCtx(), ActCommitStep, key).Get(r.ctx, nil)
		if err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return stop(StatusFailed, ReasonInvalidState)
		}
		return nil, nil
	}
}

// barrier is the single per-step approval barrier (PA-02 "one barrier
// marker per step"; PA-02-A03). Decisions are read from the authoritative
// port on entry and on every wakeup; wakeups are recorded in the inbox and
// only name IDs. Unknown or foreign action IDs, duplicate and late signals
// are ignored. A bounded timer expires the remaining actions (treated as
// denied; the ledger owns the durable expiry, PA-07).
func (r *run) barrier(key contracts.StepKey, actions []contracts.UUID) (*RunResult, error) {
	stop := func(status, reason string) (*RunResult, error) {
		res, err := r.finish(status, reason)
		return &res, err
	}
	if err := r.setStatus([]string{StatusRunning}, StatusWaitingApproval); err != nil {
		if r.cancelled(err) {
			return stop(StatusCancelled, ReasonCancelled)
		}
		return nil, err
	}
	unresolved := make([]contracts.UUID, 0, len(actions))
	for _, id := range actions {
		var d contracts.Decision
		if err := workflow.ExecuteActivity(r.dbCtx(), ActAuthorize, id).Get(r.ctx, &d); err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return nil, err
		}
		if d.Effect == contracts.EffectAsk {
			unresolved = append(unresolved, id)
		}
	}
	tctx, cancelTimer := workflow.WithCancel(r.ctx)
	defer cancelTimer()
	timer := workflow.NewTimer(tctx, min(r.cfg.ApprovalTimeout, r.untilDeadline()))
	expired := false
	for len(unresolved) > 0 && !expired {
		var sig ApprovalWakeup
		got := false
		sel := workflow.NewSelector(r.ctx)
		sel.AddReceive(r.wake, func(c workflow.ReceiveChannel, _ bool) { c.Receive(r.ctx, &sig); got = true })
		sel.AddFuture(timer, func(workflow.Future) { expired = true })
		sel.AddReceive(r.ctx.Done(), func(workflow.ReceiveChannel, bool) {})
		sel.Select(r.ctx)
		if r.ctx.Err() != nil {
			return stop(StatusCancelled, ReasonCancelled)
		}
		if !got || sig.Validate() != nil {
			continue
		}
		idx := -1
		for i, id := range unresolved {
			if id == sig.ActionID {
				idx = i
				break
			}
		}
		if idx < 0 {
			continue // foreign, stale or already resolved action
		}
		var wr WakeupResult
		err := workflow.ExecuteActivity(r.dbCtx(), ActConsumeWakeup,
			WakeupInput{RunID: key.RunID, EventID: sig.EventID, ActionID: sig.ActionID}).Get(r.ctx, &wr)
		if err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return nil, err
		}
		if wr.Decision.Effect != contracts.EffectAsk {
			unresolved = append(unresolved[:idx], unresolved[idx+1:]...)
		}
	}
	if err := r.setStatus([]string{StatusWaitingApproval}, StatusRunning); err != nil {
		if r.cancelled(err) {
			return stop(StatusCancelled, ReasonCancelled)
		}
		return nil, err
	}
	return nil, nil
}

// pausedUntilResume parks a run while the system is halted. It resumes only
// when a resume signal arrives and LoadRun reports the fence open; a stale
// fence fails the run (no automatic catch-up after restore). Returns
// ok=false with the final result otherwise.
func (r *run) pausedUntilResume() (bool, *RunResult, error) {
	stop := func(status, reason string) (bool, *RunResult, error) {
		res, err := r.finish(status, reason)
		return false, &res, err
	}
	if err := r.setStatus([]string{StatusRunning}, StatusPaused); err != nil {
		if r.cancelled(err) {
			return stop(StatusCancelled, ReasonCancelled)
		}
		return false, nil, err
	}
	tctx, cancelTimer := workflow.WithCancel(r.ctx)
	defer cancelTimer()
	deadline := workflow.NewTimer(tctx, r.untilDeadline())
	for {
		timedOut := false
		sel := workflow.NewSelector(r.ctx)
		sel.AddReceive(r.resume, func(c workflow.ReceiveChannel, _ bool) {
			var s ResumeSignal
			c.Receive(r.ctx, &s)
		})
		sel.AddFuture(deadline, func(workflow.Future) { timedOut = true })
		sel.AddReceive(r.ctx.Done(), func(workflow.ReceiveChannel, bool) {})
		sel.Select(r.ctx)
		switch {
		case r.ctx.Err() != nil:
			return stop(StatusCancelled, ReasonCancelled)
		case timedOut:
			return stop(StatusFailed, ReasonDeadlineExceeded)
		}
		if err := r.loadRun(); err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return false, nil, err
		}
		switch {
		case r.meta.CancelRequested:
			return stop(StatusCancelled, ReasonCancelled)
		case r.meta.FenceStale:
			return stop(StatusFailed, ReasonStaleFence)
		case r.meta.FenceHalted:
			continue
		}
		if err := r.setStatus([]string{StatusPaused}, StatusRunning); err != nil {
			if r.cancelled(err) {
				return stop(StatusCancelled, ReasonCancelled)
			}
			return false, nil, err
		}
		return true, nil, nil
	}
}

// waitReconciliation parks a run whose model attempt outcome is unknown
// (PA-02 "Unknown paid attempt blocks until reconciliation"). Only
// cancellation or the run deadline ends the wait in this slice; the
// reconciliation/new-attempt authorization path is PA-03/PA-18 (later).
func (r *run) waitReconciliation() (*RunResult, error) {
	stop := func(status, reason string) (*RunResult, error) {
		res, err := r.finish(status, reason)
		return &res, err
	}
	if err := r.setStatus([]string{StatusRunning}, StatusWaitingReconciliation); err != nil {
		if r.cancelled(err) {
			return stop(StatusCancelled, ReasonCancelled)
		}
		return nil, err
	}
	err := workflow.Sleep(r.ctx, r.untilDeadline())
	if r.ctx.Err() != nil || errors.Is(err, workflow.ErrCanceled) {
		return stop(StatusCancelled, ReasonCancelled)
	}
	return stop(StatusFailed, ReasonReconciliationTimeout)
}
