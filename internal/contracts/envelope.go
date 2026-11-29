package contracts

import (
	"errors"
	"time"
)

// EnvelopeSchemaVersion is the outbox event envelope schema version.
const EnvelopeSchemaVersion = 1

// ErrInvalidEnvelope is returned for a malformed event envelope.
var ErrInvalidEnvelope = errors.New("contracts: invalid event envelope")

// EventEnvelope is the outbox envelope (contracts.md "Event envelope":
// event_id, schema_version, owner_id, aggregate_id, revision,
// correlation_id, occurred_at, payload_ref, label envelope). It carries IDs,
// revision, labels and an optional payload ref; never raw content or
// secrets. SubjectID (W0-03) optionally names the typed entity the event is
// about when it differs from the aggregate (for example the action whose
// approval woke the run aggregate); it is an ID only and confers no
// authority: consumers re-read authoritative state.
type EventEnvelope struct {
	EventID       UUID          `json:"event_id"`
	SchemaVersion int           `json:"schema_version"`
	OwnerID       UUID          `json:"owner_id"`
	AggregateID   UUID          `json:"aggregate_id"`
	Revision      int64         `json:"revision"`
	CorrelationID UUID          `json:"correlation_id"`
	OccurredAt    time.Time     `json:"occurred_at"`
	PayloadRef    *UUID         `json:"payload_ref"`
	SubjectID     *UUID         `json:"subject_id,omitempty"`
	Labels        LabelEnvelope `json:"labels"`
}

// Validate checks structure.
func (e EventEnvelope) Validate() error {
	if e.EventID.Validate() != nil || e.SchemaVersion != EnvelopeSchemaVersion || e.OwnerID.Validate() != nil ||
		e.AggregateID.Validate() != nil || e.Revision < 1 || e.CorrelationID.Validate() != nil ||
		e.OccurredAt.IsZero() || e.Labels.Validate() != nil {
		return ErrInvalidEnvelope
	}
	if e.PayloadRef != nil && e.PayloadRef.Validate() != nil {
		return ErrInvalidEnvelope
	}
	if e.SubjectID != nil && e.SubjectID.Validate() != nil {
		return ErrInvalidEnvelope
	}
	return nil
}
