package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// Run modes that start a durable root workflow. Direct runs have no
// Temporal workflow (runs CHECK) and are not created here.
const (
	ModeWorkflow   = "workflow"
	ModeAutonomous = "autonomous"
)

// RootRunRequest is the API-side request to create a durable root run.
// OwnerID is never part of the request: it is taken from the verified
// AuthContext (contracts.md "never accept a caller/model-authored
// principal").
type RootRunRequest struct {
	SessionID      contracts.UUID
	BotID          contracts.UUID
	Mode           string
	Origin         string
	Labels         contracts.LabelEnvelope
	Deadline       time.Time
	MaxSteps       int32
	PolicyRevision int64
	CorrelationID  contracts.UUID
}

func (r RootRunRequest) validate(now time.Time) error {
	if r.SessionID.Validate() != nil || r.BotID.Validate() != nil || r.CorrelationID.Validate() != nil {
		return ErrInvalidInput
	}
	if r.Mode != ModeWorkflow && r.Mode != ModeAutonomous {
		return ErrInvalidInput
	}
	if r.Labels.Validate() != nil || r.MaxSteps < 1 || r.PolicyRevision < 1 || !r.Deadline.After(now) {
		return ErrInvalidInput
	}
	if !identRe(r.Origin) {
		return ErrInvalidInput
	}
	return nil
}

// identRe mirrors the pa_ident domain: ^[a-z][a-z0-9_.]{0,62}$.
func identRe(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// EventEnvelope is the outbox envelope (contracts.md "Event envelope").
// It carries IDs, revision, labels and an optional payload ref; never raw
// content or secrets.
type EventEnvelope struct {
	EventID       contracts.UUID          `json:"event_id"`
	SchemaVersion int                     `json:"schema_version"`
	OwnerID       contracts.UUID          `json:"owner_id"`
	AggregateID   contracts.UUID          `json:"aggregate_id"`
	Revision      int64                   `json:"revision"`
	CorrelationID contracts.UUID          `json:"correlation_id"`
	OccurredAt    time.Time               `json:"occurred_at"`
	PayloadRef    *contracts.UUID         `json:"payload_ref"`
	Labels        contracts.LabelEnvelope `json:"labels"`
}

// Validate checks structure.
func (e EventEnvelope) Validate() error {
	if e.EventID.Validate() != nil || e.SchemaVersion != EnvelopeSchemaVersion || e.OwnerID.Validate() != nil ||
		e.AggregateID.Validate() != nil || e.Revision < 1 || e.CorrelationID.Validate() != nil ||
		e.OccurredAt.IsZero() || e.Labels.Validate() != nil {
		return ErrInvalidInput
	}
	if e.PayloadRef != nil && e.PayloadRef.Validate() != nil {
		return ErrInvalidInput
	}
	return nil
}

// ErrHalted is returned when the system fence is halted.
var ErrHalted = domainErr(contracts.CodeHalted, "system halted")

func insertOutbox(ctx context.Context, tx pgx.Tx, eventType string, env EventEnvelope, fence contracts.Fence) error {
	if err := env.Validate(); err != nil {
		return err
	}
	body, err := json.Marshal(env)
	if err != nil {
		return ErrInvalidInput
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox (id, owner_id, event_id, event_type, schema_version, aggregate_id,
		revision, correlation_id, envelope, restore_epoch, halt_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		contracts.NewV7().String(), env.OwnerID.String(), env.EventID.String(), eventType, env.SchemaVersion,
		env.AggregateID.String(), env.Revision, env.CorrelationID.String(), body, fence.RestoreEpoch, fence.HaltGeneration)
	return err
}

// CreateRootRunTx inserts a queued root run and its run.start outbox event
// in the caller's transaction (contracts.md "Root run + outbox
// atomically"). It performs no network I/O: the workflow is started only by
// the dispatcher, so a crash after commit leaves a durable start request and
// a crash before commit leaves nothing. The run ID and event ID are server
// generated. The current fence is captured into the run and the event; a
// halted system refuses new root runs (HALTED, fail closed).
//
// tx must belong to the pa_api role.
func CreateRootRunTx(ctx context.Context, tx pgx.Tx, auth contracts.AuthContext, req RootRunRequest) (contracts.UUID, error) {
	if auth.Validate() != nil || auth.Principal.Role != contracts.RoleOwner {
		return contracts.UUID{}, domainErr(contracts.CodeUnauthenticated, "owner authentication required")
	}
	now := time.Now().UTC()
	if err := req.validate(now); err != nil {
		return contracts.UUID{}, domainErr(contracts.CodeInvalid, "invalid run request")
	}
	// Fence first (contracts.md lock order).
	st, err := systemstate.ReadTx(ctx, tx)
	if err != nil {
		return contracts.UUID{}, domainErr(contracts.CodeUnavailable, "system state unavailable")
	}
	if st.Halted {
		return contracts.UUID{}, ErrHalted
	}
	fence := st.Fence()
	owner := auth.Principal.OwnerID
	runID := contracts.NewV7()
	labels, err := json.Marshal(req.Labels)
	if err != nil {
		return contracts.UUID{}, domainErr(contracts.CodeInvalid, "invalid labels")
	}
	_, err = tx.Exec(ctx, `INSERT INTO runs (id, owner_id, session_id, bot_id, root_run_id, mode, start_mode,
		workflow_type, origin, temporal_workflow_id, status, revision, labels, deadline, max_steps,
		policy_revision, fence_epoch, halt_generation)
		VALUES ($1, $2, $3, $4, $1, $5, 'root', 'agent', $6, $7, 'queued', 1, $8, $9, $10, $11, $12, $13)`,
		runID.String(), owner.String(), req.SessionID.String(), req.BotID.String(), req.Mode, req.Origin,
		WorkflowID(runID), labels, req.Deadline, req.MaxSteps, req.PolicyRevision, fence.RestoreEpoch, fence.HaltGeneration)
	if err != nil {
		return contracts.UUID{}, fmt.Errorf("runtime: insert run: %w", err)
	}
	env := EventEnvelope{
		EventID: contracts.NewV7(), SchemaVersion: EnvelopeSchemaVersion, OwnerID: owner, AggregateID: runID,
		Revision: 1, CorrelationID: req.CorrelationID, OccurredAt: now.Truncate(time.Microsecond), Labels: req.Labels,
	}
	if err := insertOutbox(ctx, tx, EventRunStart, env, fence); err != nil {
		return contracts.UUID{}, fmt.Errorf("runtime: insert outbox: %w", err)
	}
	return runID, nil
}

// TxBeginner is satisfied by *pgx.Conn and *pgxpool.Pool.
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// CreateRootRun runs CreateRootRunTx in its own transaction and commits.
func CreateRootRun(ctx context.Context, db TxBeginner, auth contracts.AuthContext, req RootRunRequest) (contracts.UUID, error) {
	var id contracts.UUID
	err := inTx(ctx, db, func(tx pgx.Tx) error {
		var err error
		id, err = CreateRootRunTx(ctx, tx, auth, req)
		return err
	})
	return id, err
}

func inTx(ctx context.Context, db TxBeginner, f func(pgx.Tx) error) (err error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()
	if err = f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RequestCancel records an owner cancellation (PA-02-A04): CAS the run to
// cancelling with cancel_requested_at and enqueue a run.cancel outbox event
// in one transaction. It performs no Temporal I/O. Cancelling an already
// cancelling run is a no-op; a terminal run returns CONFLICT (terminal
// outcome is immutable). Cancellation is allowed while halted: it only
// stops work.
//
// db must belong to the pa_api role.
func RequestCancel(ctx context.Context, db TxBeginner, auth contracts.AuthContext, runID, correlationID contracts.UUID) error {
	if auth.Validate() != nil || auth.Principal.Role != contracts.RoleOwner {
		return domainErr(contracts.CodeUnauthenticated, "owner authentication required")
	}
	if runID.Validate() != nil || correlationID.Validate() != nil {
		return domainErr(contracts.CodeInvalid, "invalid cancel request")
	}
	owner := auth.Principal.OwnerID
	return inTx(ctx, db, func(tx pgx.Tx) error {
		st, err := systemstate.ReadTx(ctx, tx)
		if err != nil {
			return domainErr(contracts.CodeUnavailable, "system state unavailable")
		}
		var status string
		var revision int64
		var labelsJSON []byte
		err = tx.QueryRow(ctx, `SELECT status, revision, labels FROM runs
			WHERE owner_id = $1 AND id = $2 AND start_mode = 'root' FOR UPDATE`,
			owner.String(), runID.String()).Scan(&status, &revision, &labelsJSON)
		if errors.Is(err, pgx.ErrNoRows) {
			return domainErr(contracts.CodeNotFound, "run not found")
		}
		if err != nil {
			return err
		}
		switch {
		case status == StatusCancelling:
			return nil
		case IsTerminal(status):
			return domainErr(contracts.CodeConflict, "run already terminal")
		}
		var labels contracts.LabelEnvelope
		if err := json.Unmarshal(labelsJSON, &labels); err != nil || labels.Validate() != nil {
			return domainErr(contracts.CodeInvalid, "invalid stored labels")
		}
		tag, err := tx.Exec(ctx, `UPDATE runs SET status = 'cancelling', cancel_requested_at = now(),
			revision = revision + 1, updated_at = now()
			WHERE owner_id = $1 AND id = $2 AND revision = $3`, owner.String(), runID.String(), revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return domainErr(contracts.CodeConflict, "run changed concurrently")
		}
		env := EventEnvelope{
			EventID: contracts.NewV7(), SchemaVersion: EnvelopeSchemaVersion, OwnerID: owner, AggregateID: runID,
			Revision: revision + 1, CorrelationID: correlationID, OccurredAt: time.Now().UTC().Truncate(time.Microsecond),
			Labels: labels,
		}
		return insertOutbox(ctx, tx, EventRunCancel, env, st.Fence())
	})
}
