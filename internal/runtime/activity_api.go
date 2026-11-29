package runtime

import (
	"context"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Exported activity entry points return pointers. The Temporal SDK encodes
// a non-nil result even when the activity also returns an error; a zero
// struct containing contracts.UUID/Effect fails to encode (zero IDs and
// empty enums are rejected on the wire by design), and the encoding error
// would REPLACE the typed activity error, turning a non-retryable HALTED or
// UNKNOWN_EFFECT into a generic retryable failure. Returning nil on error
// keeps the typed error intact (regression test:
// TestPA02_ErrorResultKeepsTypedError).

func ptr[T any](v T, err error) (*T, error) {
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// LoadRun returns the ID/status projection of a root run plus the current
// fence evaluation. A fence read failure is an error (fail closed).
func (a *Activities) LoadRun(ctx context.Context, runID contracts.UUID) (*RunMeta, error) {
	return ptr(a.loadRun(ctx, runID))
}

// BuildContext freezes the context of one step; see buildContext.
func (a *Activities) BuildContext(ctx context.Context, key contracts.StepKey) (*contracts.Ref, error) {
	return ptr(a.buildContext(ctx, key))
}

// CompleteModelStep performs at most one model call per step; see
// completeModelStep.
func (a *Activities) CompleteModelStep(ctx context.Context, key contracts.StepKey, contextRef contracts.Ref) (*ModelStepResult, error) {
	return ptr(a.completeModelStep(ctx, key, contextRef))
}

// Authorize returns the authoritative decision for an action; see authorize.
func (a *Activities) Authorize(ctx context.Context, actionID contracts.UUID) (*contracts.Decision, error) {
	return ptr(a.authorize(ctx, actionID))
}

// ConsumeWakeup records a wakeup in the inbox and returns the authoritative
// decision; see consumeWakeup.
func (a *Activities) ConsumeWakeup(ctx context.Context, in WakeupInput) (*WakeupResult, error) {
	return ptr(a.consumeWakeup(ctx, in))
}
