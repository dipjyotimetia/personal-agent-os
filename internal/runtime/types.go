// Package runtime is the PA-02 durable agent runtime slice implemented by
// W0-02: root run + outbox creation, the outbox dispatcher that starts the
// root Temporal workflow, the deterministic AgentRun workflow and the
// activities that project its progress into PostgreSQL (runs, run_steps,
// inbox).
//
// Authority and state split (PA-02, ADR-002): PostgreSQL owns business
// truth; Temporal owns progression. Workflow history carries only IDs,
// refs (artifact ID, digest, labels) and safe status codes, never prompt,
// response or argument content. Model, context and action ledger access are
// ports (ModelGateway, ContextSource, ActionPort); G0 wires synthetic fakes
// from runtimetest, production wiring is a later slice and fails closed if
// a port is missing.
package runtime

import (
	"context"
	"errors"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Task queues (PA-02 "Task queues agent-workflow-v1, model-activity-v1,
// broker-activity-v1"). broker-activity-v1 is used from W0-03.
const (
	TaskQueueAgentWorkflow = "agent-workflow-v1"
	TaskQueueModelActivity = "model-activity-v1"
)

// Workflow, signal and activity names. Names are part of the history
// contract: renaming one breaks replay of existing histories.
const (
	WorkflowAgentRun = "AgentRun"

	SignalApprovalWakeup = "approval-wakeup"
	SignalResume         = "run-resume"

	ActLoadRun           = "LoadRun"
	ActSetRunStatus      = "SetRunStatus"
	ActBuildContext      = "BuildContext"
	ActCompleteModelStep = "CompleteModelStep"
	ActPersistProposals  = "PersistProposals"
	ActAuthorize         = "Authorize"
	ActConsumeWakeup     = "ConsumeWakeup"
	ActCommitStep        = "CommitStep"
	ActFinalizeRun       = "FinalizeRun"
)

// Outbox event types written by this package (pa_ident format).
const (
	EventRunStart  = "run.start"
	EventRunCancel = "run.cancel"
	// EventApprovalWakeup is written by the PA-07 approvals service and
	// sweeps (internal/outbox.EventApprovalWakeup); aggregate = run,
	// subject_id = action. Relayed as SignalApprovalWakeup (W0-03).
	EventApprovalWakeup = "action.approval_wakeup"
)

// EnvelopeSchemaVersion is the outbox envelope schema version.
const EnvelopeSchemaVersion = contracts.EnvelopeSchemaVersion

// Run statuses (runs.status CHECK in 00003).
const (
	StatusQueued                = "queued"
	StatusRunning               = "running"
	StatusPaused                = "paused"
	StatusWaitingApproval       = "waiting_approval"
	StatusWaitingChild          = "waiting_child"
	StatusWaitingReconciliation = "waiting_reconciliation"
	StatusCancelling            = "cancelling"
	StatusSucceeded             = "succeeded"
	StatusFailed                = "failed"
	StatusCancelled             = "cancelled"
)

// IsTerminal reports whether status is a terminal run status (immutable).
func IsTerminal(status string) bool {
	return status == StatusSucceeded || status == StatusFailed || status == StatusCancelled
}

// Terminal reasons (pa_ident).
const (
	ReasonCompleted             = "completed"
	ReasonCancelled             = "cancelled"
	ReasonDeadlineExceeded      = "deadline_exceeded"
	ReasonReconciliationTimeout = "reconciliation_timeout"
	ReasonStaleFence            = "stale_fence"
	ReasonInvalidState          = "invalid_state"
)

// Application error types carried by Temporal ApplicationErrors raised by
// activities. They are the contracts error codes plus two durable outcomes
// that are not errors in the API sense.
const (
	ErrTypeUnknownEffect   = contracts.OutcomeUnknownEffect // claimed paid attempt without committed result
	ErrTypeCancelRequested = "CANCEL_REQUESTED"
)

// WorkflowID returns the deterministic Temporal workflow ID of a root run:
// "agent/<runUUID>" (PA-02). The same run can therefore never have two
// logical workflows; the server rejects a duplicate start.
func WorkflowID(runID contracts.UUID) string { return "agent/" + runID.String() }

// InboxConsumerWakeup is the inbox consumer of approval wakeup events. The
// event ID is globally unique (outbox.event_id UNIQUE), so one consumer name
// suffices for all runs.
const InboxConsumerWakeup = "agent.wakeup"

// RunInput is the AgentRun workflow input (PA-02 RunInput). Checkpoint is
// set only by Continue-As-New and carries logical IDs forward.
type RunInput struct {
	RunID      contracts.UUID `json:"run_id"`
	Revision   int64          `json:"revision"`
	Checkpoint *RunCheckpoint `json:"checkpoint,omitempty"`
}

// ErrInvalidInput is returned for malformed workflow/activity input.
var ErrInvalidInput = errors.New("runtime: invalid input")

// Validate checks structure.
func (in RunInput) Validate() error {
	if in.RunID.Validate() != nil || in.Revision < 1 {
		return ErrInvalidInput
	}
	if in.Checkpoint != nil && in.Checkpoint.Validate() != nil {
		return ErrInvalidInput
	}
	return nil
}

// RunCheckpoint is the logical state carried across Continue-As-New (PA-02
// RunCheckpoint). Step is the last committed step number (0 = none).
// PendingActionIDs is always empty at a checkpoint because Continue-As-New
// happens only at a step boundary with no open barrier; the field exists so
// a future barrier-spanning checkpoint keeps the same wire shape.
type RunCheckpoint struct {
	Step             int32            `json:"step"`
	State            string           `json:"state"`
	ContextRef       *contracts.UUID  `json:"context_ref,omitempty"`
	ResultRef        *contracts.UUID  `json:"result_ref,omitempty"`
	PendingActionIDs []contracts.UUID `json:"pending_action_ids,omitempty"`
	Generation       int32            `json:"generation"`
}

// Validate checks structure.
func (c RunCheckpoint) Validate() error {
	if c.Step < 0 || c.Generation < 1 || c.State != StatusRunning {
		return ErrInvalidInput
	}
	for _, id := range c.PendingActionIDs {
		if id.Validate() != nil {
			return ErrInvalidInput
		}
	}
	return nil
}

// RunMeta is the ID/status-only projection of a run returned by LoadRun.
type RunMeta struct {
	RunID           contracts.UUID  `json:"run_id"`
	OwnerID         contracts.UUID  `json:"owner_id"`
	Status          string          `json:"status"`
	Revision        int64           `json:"revision"`
	MaxSteps        int32           `json:"max_steps"`
	Deadline        time.Time       `json:"deadline"`
	CancelRequested bool            `json:"cancel_requested"`
	Fence           contracts.Fence `json:"fence"`
	FenceHalted     bool            `json:"fence_halted"`
	FenceStale      bool            `json:"fence_stale"`
}

// RunResult is the AgentRun workflow result.
type RunResult struct {
	RunID          contracts.UUID `json:"run_id"`
	Status         string         `json:"status"`
	Reason         string         `json:"reason"`
	StepsCommitted int32          `json:"steps_committed"`
}

// ApprovalWakeup is the approval wakeup signal payload: IDs only. It
// confers no authority; the receiving activity reads the authoritative
// decision (PA-02 "no signal confers authority").
type ApprovalWakeup struct {
	EventID  contracts.UUID `json:"event_id"`
	ActionID contracts.UUID `json:"action_id"`
}

// Validate checks structure.
func (w ApprovalWakeup) Validate() error {
	if w.EventID.Validate() != nil || w.ActionID.Validate() != nil {
		return ErrInvalidInput
	}
	return nil
}

// ResumeSignal asks a paused run to re-read the fence. It carries no
// authority: the run resumes only if LoadRun reports the fence open.
type ResumeSignal struct {
	EventID contracts.UUID `json:"event_id"`
}

// SetStatusInput is the SetRunStatus activity input (CAS on From).
type SetStatusInput struct {
	RunID contracts.UUID `json:"run_id"`
	From  []string       `json:"from"`
	To    string         `json:"to"`
}

// FinalizeInput is the FinalizeRun activity input.
type FinalizeInput struct {
	RunID  contracts.UUID `json:"run_id"`
	Status string         `json:"status"`
	Reason string         `json:"reason"`
}

// ModelStepResult is the CompleteModelStep result. Reused is true when a
// previously committed response was returned without a new model call.
type ModelStepResult struct {
	Response contracts.Ref `json:"response"`
	Attempt  int64         `json:"attempt"`
	Reused   bool          `json:"reused"`
}

// WakeupInput is the ConsumeWakeup activity input.
type WakeupInput struct {
	RunID    contracts.UUID `json:"run_id"`
	EventID  contracts.UUID `json:"event_id"`
	ActionID contracts.UUID `json:"action_id"`
}

// WakeupResult reports inbox deduplication and the authoritative decision.
type WakeupResult struct {
	Duplicate bool               `json:"duplicate"`
	Decision  contracts.Decision `json:"decision"`
}

// ModelCallKey is the PA-03 stable key of one model call:
// (run, step, purpose, attempt).
type ModelCallKey struct {
	RunID   contracts.UUID
	StepNo  int32
	Purpose string
	Attempt int64
}

// ModelRequest is what the gateway receives. Prompt bytes exist only
// inside the activity and the gateway, never in workflow history.
type ModelRequest struct {
	Key    ModelCallKey
	Prompt []byte
	Labels contracts.LabelEnvelope
}

// ModelResponse is the gateway result (content stays in the activity).
type ModelResponse struct {
	Content []byte
}

// ModelGateway is the PA-03 port used by CompleteModelStep. G0 uses the
// synthetic runtimetest.MockModel only; no real provider is reachable.
type ModelGateway interface {
	Complete(ctx context.Context, req ModelRequest) (ModelResponse, error)
}

// ContextSource is the PA-04 ContextBuilder port: it returns the frozen
// context bytes for one step. It must be deterministic for a given
// (owner, step) so the stored context digest can be re-verified before the
// model call.
type ContextSource interface {
	Assemble(ctx context.Context, ownerID contracts.UUID, key contracts.StepKey) ([]byte, error)
}

// ActionPort is the PA-05/PA-06/PA-07 port (action ledger and approvals,
// W0-03). PersistProposals is idempotent per step and returns stable action
// IDs in proposal-ordinal order; Decision returns the authoritative current
// approval decision (EffectAsk while still pending).
type ActionPort interface {
	PersistProposals(ctx context.Context, key contracts.StepKey, responseRef contracts.UUID) ([]contracts.UUID, error)
	Decision(ctx context.Context, actionID contracts.UUID) (contracts.Decision, error)
}
