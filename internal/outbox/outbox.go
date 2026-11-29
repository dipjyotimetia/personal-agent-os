// Package outbox writes PA-02 root outbox rows inside the caller's
// business transaction (contracts.md "outbox atomically", "No nested
// commits"). It is shared by the runtime (run.start/run.cancel), the
// broker and approvals (ID-only action events and approval wakeups). It
// never reads, leases or relays events; the PA-02 dispatcher does that.
package outbox

import (
	"context"
	"encoding/json"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// Event types emitted by W0-03 (pa_ident format).
const (
	// EventApprovalWakeup wakes the run aggregate after an approval was
	// decided or expired; SubjectID names the action. Delivered by the
	// PA-02 dispatcher as the approval-wakeup signal (IDs only).
	EventApprovalWakeup = "action.approval_wakeup"
	// EventActionState records an action state transition for projections
	// (PA-16 UI, later slice). IDs and state only.
	EventActionState = "action.state_changed"
)

// InsertTx validates env and inserts one outbox row with a fresh server
// generated row ID, capturing fence. db must be the caller's transaction.
func InsertTx(ctx context.Context, db store.DBTX, eventType string, env contracts.EventEnvelope, fence contracts.Fence) error {
	if err := env.Validate(); err != nil {
		return err
	}
	if fence.Validate() != nil {
		return contracts.ErrInvalidEnvelope
	}
	body, err := json.Marshal(env)
	if err != nil {
		return contracts.ErrInvalidEnvelope
	}
	_, err = db.Exec(ctx, `INSERT INTO outbox (id, owner_id, event_id, event_type, schema_version, aggregate_id,
		revision, correlation_id, envelope, restore_epoch, halt_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		contracts.NewV7().String(), env.OwnerID.String(), env.EventID.String(), eventType, env.SchemaVersion,
		env.AggregateID.String(), env.Revision, env.CorrelationID.String(), body, fence.RestoreEpoch, fence.HaltGeneration)
	return err
}
