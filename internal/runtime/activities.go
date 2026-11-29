package runtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// Activities implements the PA-02 AgentActivities against PostgreSQL as the
// pa_worker role. Every method is idempotent: retries re-enter a CAS or
// unique-key guarded path, so a crash at any point cannot create a second
// step, response or model call. Content (context and response bytes) exists
// only inside activities and ports; results returned to the workflow are
// IDs, refs and safe status codes.
//
// G0 limitation: artifact rows record digest, size and labels of the
// synthetic content, but the bytes are not written to a blob store (PA-17
// storage is a later slice); blobs are therefore inserted in state
// 'quarantine' and never claim verification.
type Activities struct {
	DB      *pgxpool.Pool // pa_worker
	Model   ModelGateway
	Context ContextSource
	Actions ActionPort
}

const (
	mediaContext  = "application/vnd.pa.context+json"
	mediaResponse = "application/vnd.pa.model-response+json"
	modelPurpose  = "agent_step"
)

func (a *Activities) db() (*pgxpool.Pool, error) {
	if a == nil || a.DB == nil {
		return nil, actErr(string(contracts.CodeUnavailable), "database not configured")
	}
	return a.DB, nil
}

// dbErr maps a database error to a detail-free activity error. Constraint,
// data and privilege errors are permanent (non-retryable CONFLICT, INVALID,
// FORBIDDEN): retrying cannot succeed and must not loop. Anything else
// (connection loss, outage, serialization) is retryable: a DB outage pauses
// progress; it never skips a guard.
func dbErr(err error) error {
	if err == nil {
		return nil
	}
	if errType(err) != "" {
		return err
	}
	var de *contracts.DomainError
	if errors.As(err, &de) {
		return actErr(string(de.Code), de.SafeMessage)
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && len(pe.Code) == 5 {
		switch pe.Code[:2] {
		case "23":
			return actErr(string(contracts.CodeConflict), "constraint violation")
		case "22":
			return actErr(string(contracts.CodeInvalid), "invalid data")
		case "42":
			return actErr(string(contracts.CodeForbidden), "database privilege or schema error")
		}
	}
	return retryableErr("database unavailable")
}

type runFacts struct {
	owner           contracts.UUID
	status          string
	revision        int64
	maxSteps        int32
	deadline        time.Time
	cancelRequested bool
	fence           contracts.Fence
	labels          contracts.LabelEnvelope
}

func loadRunFacts(ctx context.Context, db store.DBTX, runID contracts.UUID, lock bool) (runFacts, error) {
	var f runFacts
	var owner string
	var labels []byte
	q := `SELECT owner_id, status, revision, max_steps, deadline, cancel_requested_at IS NOT NULL,
			fence_epoch, halt_generation, labels
		FROM runs WHERE id = $1 AND start_mode = 'root'`
	if lock {
		q += " FOR UPDATE"
	}
	err := db.QueryRow(ctx, q, runID.String()).Scan(&owner, &f.status, &f.revision, &f.maxSteps, &f.deadline,
		&f.cancelRequested, &f.fence.RestoreEpoch, &f.fence.HaltGeneration, &labels)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, actErr(string(contracts.CodeNotFound), "run not found")
	}
	if err != nil {
		return f, err
	}
	if f.owner, err = contracts.ParseUUID(owner); err != nil {
		return f, actErr(string(contracts.CodeInvalid), "invalid stored run")
	}
	if err := json.Unmarshal(labels, &f.labels); err != nil || f.labels.Validate() != nil {
		return f, actErr(string(contracts.CodeInvalid), "invalid stored labels")
	}
	return f, nil
}

// LoadRun returns the ID/status projection of a root run plus the current
// fence evaluation. A fence read failure is an error (fail closed).
func (a *Activities) loadRun(ctx context.Context, runID contracts.UUID) (RunMeta, error) {
	db, err := a.db()
	if err != nil {
		return RunMeta{}, err
	}
	if runID.Validate() != nil {
		return RunMeta{}, actErr(string(contracts.CodeInvalid), "invalid run id")
	}
	f, err := loadRunFacts(ctx, db, runID, false)
	if err != nil {
		return RunMeta{}, dbErr(err)
	}
	st, err := systemstate.ReadTx(ctx, db)
	if err != nil {
		return RunMeta{}, retryableErr("system state unavailable")
	}
	return RunMeta{
		RunID: runID, OwnerID: f.owner, Status: f.status, Revision: f.revision, MaxSteps: f.maxSteps,
		Deadline: f.deadline.UTC(), CancelRequested: f.cancelRequested, Fence: f.fence,
		FenceHalted: st.Halted, FenceStale: f.fence.StaleAgainst(st.Fence()),
	}, nil
}

var settableStatus = map[string]bool{
	StatusRunning: true, StatusPaused: true, StatusWaitingApproval: true,
	StatusWaitingChild: true, StatusWaitingReconciliation: true,
}

// SetRunStatus is a CAS projection of a non-terminal status. Terminal
// statuses go through FinalizeRun. A run whose owner requested cancellation
// returns CANCEL_REQUESTED instead of moving.
func (a *Activities) SetRunStatus(ctx context.Context, in SetStatusInput) error {
	db, err := a.db()
	if err != nil {
		return err
	}
	if in.RunID.Validate() != nil || !settableStatus[in.To] || len(in.From) == 0 {
		return actErr(string(contracts.CodeInvalid), "invalid status transition")
	}
	for _, s := range in.From {
		if !settableStatus[s] && s != StatusQueued {
			return actErr(string(contracts.CodeInvalid), "invalid status transition")
		}
	}
	tag, err := db.Exec(ctx, `UPDATE runs SET status = $2, revision = revision + 1, updated_at = now()
		WHERE id = $1 AND status = ANY($3) AND cancel_requested_at IS NULL`, in.RunID.String(), in.To, in.From)
	if err != nil {
		return dbErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	f, err := loadRunFacts(ctx, db, in.RunID, false)
	if err != nil {
		return dbErr(err)
	}
	switch {
	case f.cancelRequested:
		return actErr(ErrTypeCancelRequested, "cancel requested")
	case f.status == in.To:
		return nil // retry of an applied transition
	}
	return actErr(string(contracts.CodeConflict), "run status changed")
}

// finalizeRunTx moves a run to a terminal status exactly once. Succeeded
// requires running; failed/cancelled accept any non-terminal status.
// Cancelling also cancels steps that never claimed a model attempt;
// claimed-but-unresolved steps stay 'running' (unknown is preserved, never
// rewritten to cancelled).
func finalizeRunTx(ctx context.Context, db TxBeginner, runID contracts.UUID, status, reason string) error {
	if !IsTerminal(status) || !identRe(reason) {
		return actErr(string(contracts.CodeInvalid), "invalid terminal status")
	}
	from := []string{StatusQueued, StatusRunning, StatusPaused, StatusWaitingApproval, StatusWaitingChild,
		StatusWaitingReconciliation, StatusCancelling}
	if status == StatusSucceeded {
		from = []string{StatusRunning}
	}
	return inTx(ctx, db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE runs SET status = $2, terminal_reason = $3, revision = revision + 1,
			updated_at = now() WHERE id = $1 AND status = ANY($4)`, runID.String(), status, reason, from)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var cur string
			var cancelReq bool
			err := tx.QueryRow(ctx, `SELECT status, cancel_requested_at IS NOT NULL FROM runs WHERE id = $1`,
				runID.String()).Scan(&cur, &cancelReq)
			if err != nil {
				return err
			}
			switch {
			case cur == status:
				return nil
			case !IsTerminal(cur) && cancelReq:
				return actErr(ErrTypeCancelRequested, "cancel requested")
			}
			return actErr(string(contracts.CodeConflict), "run already terminal")
		}
		if status == StatusCancelled {
			if _, err := tx.Exec(ctx, `UPDATE run_steps SET status = 'cancelled', updated_at = now()
				WHERE run_id = $1 AND status = 'pending'`, runID.String()); err != nil {
				return err
			}
		}
		return nil
	})
}

// FinalizeRun sets the immutable terminal outcome of a run.
func (a *Activities) FinalizeRun(ctx context.Context, in FinalizeInput) error {
	db, err := a.db()
	if err != nil {
		return err
	}
	if in.RunID.Validate() != nil {
		return actErr(string(contracts.CodeInvalid), "invalid run id")
	}
	return dbErr(finalizeRunTx(ctx, db, in.RunID, in.Status, in.Reason))
}

func insertArtifact(ctx context.Context, tx pgx.Tx, owner, runID contracts.UUID, media, name string,
	content []byte, labels contracts.LabelEnvelope) (contracts.Ref, error) {
	d := contracts.SHA256(content)
	lj, err := json.Marshal(labels)
	if err != nil {
		return contracts.Ref{}, err
	}
	// ON CONFLICT without an arbiter (W0-03 fix): storage_key is derived
	// from the digest and also UNIQUE, so a concurrent insert of the same
	// blob conflicts on either index; ON CONFLICT (digest) raised 23505 on
	// storage_key under races (flaky TestPA02_A03_ConcurrentStepCompletionCAS).
	if _, err := tx.Exec(ctx, `INSERT INTO artifact_blobs (digest, size_bytes, storage_key, state)
		VALUES ($1, $2, $3, 'quarantine') ON CONFLICT DO NOTHING`,
		d[:], len(content), "sha256/"+hex.EncodeToString(d[:])); err != nil {
		return contracts.Ref{}, err
	}
	id := contracts.NewV7()
	if _, err := tx.Exec(ctx, `INSERT INTO artifacts (id, owner_id, blob_digest, run_id, media_type, display_name,
		labels, access_scope, state, revision) VALUES ($1, $2, $3, $4, $5, $6, $7, '{}', 'quarantine', 1)`,
		id.String(), owner.String(), d[:], runID.String(), media, name, lj); err != nil {
		return contracts.Ref{}, err
	}
	return contracts.Ref{ID: id, Digest: d, Labels: labels}, nil
}

func loadRef(ctx context.Context, db store.DBTX, owner contracts.UUID, id string) (contracts.Ref, error) {
	var digest, labels []byte
	err := db.QueryRow(ctx, `SELECT blob_digest, labels FROM artifacts WHERE owner_id = $1 AND id = $2`,
		owner.String(), id).Scan(&digest, &labels)
	if err != nil {
		return contracts.Ref{}, err
	}
	var r contracts.Ref
	if r.ID, err = contracts.ParseUUID(id); err != nil || len(digest) != 32 {
		return contracts.Ref{}, actErr(string(contracts.CodeInvalid), "invalid stored artifact")
	}
	copy(r.Digest[:], digest)
	if err := json.Unmarshal(labels, &r.Labels); err != nil || r.Validate() != nil {
		return contracts.Ref{}, actErr(string(contracts.CodeInvalid), "invalid stored artifact")
	}
	return r, nil
}

type stepRow struct {
	id, status           string
	checkpoint, response *string
	attemptGeneration    int64
	found                bool
}

func loadStep(ctx context.Context, db store.DBTX, key contracts.StepKey, lock bool) (stepRow, error) {
	var s stepRow
	q := `SELECT id, status, checkpoint_ref, response_ref, attempt_generation FROM run_steps
		WHERE run_id = $1 AND step_no = $2`
	if lock {
		q += " FOR UPDATE"
	}
	err := db.QueryRow(ctx, q, key.RunID.String(), key.StepNo).Scan(&s.id, &s.status, &s.checkpoint, &s.response, &s.attemptGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	s.found = err == nil
	return s, err
}

// BuildContext freezes the context of one step (PA-04 ContextBuilder port)
// as an immutable artifact and creates the run_steps row (pending,
// attempt_generation 1) atomically; UNIQUE(run_id, step_no) makes a retry
// or concurrent duplicate return the first committed context ref.
func (a *Activities) buildContext(ctx context.Context, key contracts.StepKey) (contracts.Ref, error) {
	db, err := a.db()
	if err != nil {
		return contracts.Ref{}, err
	}
	if key.Validate() != nil {
		return contracts.Ref{}, actErr(string(contracts.CodeInvalid), "invalid step key")
	}
	if a.Context == nil {
		return contracts.Ref{}, actErr(string(contracts.CodeUnavailable), "context source not configured")
	}
	f, err := loadRunFacts(ctx, db, key.RunID, false)
	if err != nil {
		return contracts.Ref{}, dbErr(err)
	}
	if s, err := loadStep(ctx, db, key, false); err != nil {
		return contracts.Ref{}, dbErr(err)
	} else if s.found && s.checkpoint != nil {
		ref, err := loadRef(ctx, db, f.owner, *s.checkpoint)
		return ref, dbErr(err)
	}
	if f.cancelRequested {
		return contracts.Ref{}, actErr(ErrTypeCancelRequested, "cancel requested")
	}
	if IsTerminal(f.status) || key.StepNo > f.maxSteps {
		return contracts.Ref{}, actErr(string(contracts.CodeConflict), "step not allowed")
	}
	content, err := a.Context.Assemble(ctx, f.owner, key)
	if err != nil {
		return contracts.Ref{}, actErr(string(contracts.CodeUnavailable), "context unavailable")
	}
	var ref contracts.Ref
	inserted := false
	err = inTx(ctx, db, func(tx pgx.Tx) error {
		var err error
		ref, err = insertArtifact(ctx, tx, f.owner, key.RunID, mediaContext, "context", content, f.labels)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO run_steps (id, owner_id, run_id, step_no, status, checkpoint_ref, attempt_generation)
			VALUES ($1, $2, $3, $4, 'pending', $5, 1) ON CONFLICT (run_id, step_no) DO NOTHING`,
			contracts.NewV7().String(), f.owner.String(), key.RunID.String(), key.StepNo, ref.ID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errStepExists
		}
		inserted = true
		return nil
	})
	if errors.Is(err, errStepExists) && !inserted {
		s, err := loadStep(ctx, db, key, false)
		if err != nil || !s.found || s.checkpoint == nil {
			return contracts.Ref{}, actErr(string(contracts.CodeConflict), "step exists without context")
		}
		ref, err := loadRef(ctx, db, f.owner, *s.checkpoint)
		return ref, dbErr(err)
	}
	return ref, dbErr(err)
}

var errStepExists = errors.New("runtime: step exists")

// CompleteModelStep performs at most one model call per step (PA-02-A02,
// PA-03 ModelCallKey):
//
//   - a committed response is returned as-is (Reused) without calling the
//     model — this is the "crash after response commit before ack" path;
//   - a claimed attempt without a committed response is an UNKNOWN paid
//     effect: it is never retried blindly; the run must be reconciled;
//   - otherwise, after re-verifying the frozen context digest, the fence
//     (halted -> HALTED, stale -> FORBIDDEN) and cancellation, the attempt
//     is claimed by CAS (pending -> running) in a committed transaction,
//     the model is called outside any transaction, and the response
//     artifact plus run_steps.response_ref are committed by CAS on the
//     attempt generation.
func (a *Activities) completeModelStep(ctx context.Context, key contracts.StepKey, contextRef contracts.Ref) (ModelStepResult, error) {
	db, err := a.db()
	if err != nil {
		return ModelStepResult{}, err
	}
	if key.Validate() != nil || contextRef.Validate() != nil {
		return ModelStepResult{}, actErr(string(contracts.CodeInvalid), "invalid step input")
	}
	if a.Model == nil || a.Context == nil {
		return ModelStepResult{}, actErr(string(contracts.CodeUnavailable), "model gateway not configured")
	}
	f, err := loadRunFacts(ctx, db, key.RunID, false)
	if err != nil {
		return ModelStepResult{}, dbErr(err)
	}
	s, err := loadStep(ctx, db, key, false)
	if err != nil {
		return ModelStepResult{}, dbErr(err)
	}
	if !s.found || s.checkpoint == nil {
		return ModelStepResult{}, actErr(string(contracts.CodeConflict), "step has no context")
	}
	if s.response != nil {
		ref, err := loadRef(ctx, db, f.owner, *s.response)
		return ModelStepResult{Response: ref, Attempt: s.attemptGeneration, Reused: true}, dbErr(err)
	}
	stored, err := loadRef(ctx, db, f.owner, *s.checkpoint)
	if err != nil {
		return ModelStepResult{}, dbErr(err)
	}
	if !stored.SameIdentity(contextRef) {
		return ModelStepResult{}, actErr(string(contracts.CodeConflict), "context ref mismatch")
	}
	prompt, err := a.Context.Assemble(ctx, f.owner, key)
	if err != nil {
		return ModelStepResult{}, actErr(string(contracts.CodeUnavailable), "context unavailable")
	}
	if contracts.SHA256(prompt) != stored.Digest {
		return ModelStepResult{}, actErr(string(contracts.CodeConflict), "context digest mismatch")
	}

	var gen int64
	err = inTx(ctx, db, func(tx pgx.Tx) error {
		st, err := systemstate.ReadTx(ctx, tx) // fence first (lock order)
		if err != nil {
			return retryableErr("system state unavailable")
		}
		cur, err := loadRunFacts(ctx, tx, key.RunID, false)
		if err != nil {
			return err
		}
		step, err := loadStep(ctx, tx, key, true)
		if err != nil {
			return err
		}
		switch {
		case !step.found:
			return actErr(string(contracts.CodeConflict), "step missing")
		case step.response != nil:
			return errReuse
		case step.status == "running":
			return actErr(ErrTypeUnknownEffect, "model attempt outcome unknown; reconciliation required")
		case step.status != "pending" || step.checkpoint == nil || *step.checkpoint != contextRef.ID.String():
			return actErr(string(contracts.CodeConflict), "step not claimable")
		case cur.cancelRequested || IsTerminal(cur.status):
			return actErr(ErrTypeCancelRequested, "cancel requested")
		case st.Halted:
			return actErr(string(contracts.CodeHalted), "system halted")
		case cur.fence.StaleAgainst(st.Fence()):
			return actErr(string(contracts.CodeForbidden), "stale fence")
		}
		tag, err := tx.Exec(ctx, `UPDATE run_steps SET status = 'running', updated_at = now()
			WHERE id = $1 AND status = 'pending' AND attempt_generation = $2`, step.id, step.attemptGeneration)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return actErr(string(contracts.CodeConflict), "attempt claim lost")
		}
		gen = step.attemptGeneration
		return nil
	})
	if errors.Is(err, errReuse) {
		return a.completeModelStep(ctx, key, contextRef)
	}
	if err != nil {
		return ModelStepResult{}, dbErr(err)
	}

	// External call: outside any transaction. Any failure after the claim
	// is an unknown paid effect (no silent resend).
	resp, err := a.Model.Complete(ctx, ModelRequest{
		Key:    ModelCallKey{RunID: key.RunID, StepNo: key.StepNo, Purpose: modelPurpose, Attempt: gen},
		Prompt: prompt, Labels: stored.Labels,
	})
	if err != nil {
		return ModelStepResult{}, actErr(ErrTypeUnknownEffect, "model attempt outcome unknown; reconciliation required")
	}
	labels, err := contracts.Derive(stored.Labels)
	if err != nil {
		return ModelStepResult{}, actErr(string(contracts.CodeInvalid), "invalid labels")
	}
	var ref contracts.Ref
	err = inTx(ctx, db, func(tx pgx.Tx) error {
		var err error
		ref, err = insertArtifact(ctx, tx, f.owner, key.RunID, mediaResponse, "model-response", resp.Content, labels)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE run_steps SET response_ref = $3, updated_at = now()
			WHERE run_id = $1 AND step_no = $2 AND status = 'running' AND attempt_generation = $4
			  AND response_ref IS NULL`, key.RunID.String(), key.StepNo, ref.ID.String(), gen)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return actErr(string(contracts.CodeConflict), "stale attempt generation")
		}
		return nil
	})
	if err != nil {
		// The response could not be committed: the attempt stays claimed
		// without a result, i.e. unknown, and a retry will report that.
		return ModelStepResult{}, dbErr(err)
	}
	return ModelStepResult{Response: ref, Attempt: gen}, nil
}

var errReuse = errors.New("runtime: response already committed")

// PersistProposals hands the committed response to the action ledger port
// and returns stable action IDs (proposal ordinal order). The response ref
// must be the step's committed response.
func (a *Activities) PersistProposals(ctx context.Context, key contracts.StepKey, responseRef contracts.Ref) ([]contracts.UUID, error) {
	db, err := a.db()
	if err != nil {
		return nil, err
	}
	if key.Validate() != nil || responseRef.Validate() != nil {
		return nil, actErr(string(contracts.CodeInvalid), "invalid step input")
	}
	if a.Actions == nil {
		return nil, actErr(string(contracts.CodeUnavailable), "action ledger not configured")
	}
	s, err := loadStep(ctx, db, key, false)
	if err != nil {
		return nil, dbErr(err)
	}
	if !s.found || s.response == nil || *s.response != responseRef.ID.String() {
		return nil, actErr(string(contracts.CodeConflict), "response not committed")
	}
	ids, err := a.Actions.PersistProposals(ctx, key, responseRef.ID)
	if err != nil {
		return nil, retryableErr("action ledger unavailable")
	}
	for _, id := range ids {
		if id.Validate() != nil {
			return nil, actErr(string(contracts.CodeInvalid), "invalid action id")
		}
	}
	return ids, nil
}

// Authorize returns the authoritative decision for an action. Anything but
// an exact valid allow/deny/ask is reported as deny.
func (a *Activities) authorize(ctx context.Context, actionID contracts.UUID) (contracts.Decision, error) {
	if actionID.Validate() != nil {
		return contracts.Decision{}, actErr(string(contracts.CodeInvalid), "invalid action id")
	}
	if a == nil || a.Actions == nil {
		return contracts.Decision{}, actErr(string(contracts.CodeUnavailable), "action ledger not configured")
	}
	d, err := a.Actions.Decision(ctx, actionID)
	if err != nil {
		return contracts.Decision{}, retryableErr("approval state unavailable")
	}
	if !d.Effect.Valid() {
		return contracts.Decision{Effect: contracts.EffectDeny, ReasonCode: "invalid_decision"}, nil
	}
	return d, nil
}

// ConsumeWakeup records the wakeup event in the inbox (consumer, event_id)
// and returns the authoritative decision. Duplicate reports a previously
// recorded event; the decision is returned either way because wakeups carry
// no authority and resolving an action is idempotent.
func (a *Activities) consumeWakeup(ctx context.Context, in WakeupInput) (WakeupResult, error) {
	db, err := a.db()
	if err != nil {
		return WakeupResult{}, err
	}
	if in.RunID.Validate() != nil || in.EventID.Validate() != nil || in.ActionID.Validate() != nil {
		return WakeupResult{}, actErr(string(contracts.CodeInvalid), "invalid wakeup")
	}
	tag, err := db.Exec(ctx, `INSERT INTO inbox (consumer, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		InboxConsumerWakeup, in.EventID.String())
	if err != nil {
		return WakeupResult{}, dbErr(err)
	}
	d, err := a.authorize(ctx, in.ActionID)
	if err != nil {
		return WakeupResult{}, err
	}
	return WakeupResult{Duplicate: tag.RowsAffected() == 0, Decision: d}, nil
}

// CommitStep marks a step committed exactly once (CAS running -> committed
// with a committed response). A retry of an applied commit is a no-op.
func (a *Activities) CommitStep(ctx context.Context, key contracts.StepKey) error {
	db, err := a.db()
	if err != nil {
		return err
	}
	if key.Validate() != nil {
		return actErr(string(contracts.CodeInvalid), "invalid step key")
	}
	tag, err := db.Exec(ctx, `UPDATE run_steps SET status = 'committed', committed_at = now(), updated_at = now()
		WHERE run_id = $1 AND step_no = $2 AND status = 'running' AND response_ref IS NOT NULL`,
		key.RunID.String(), key.StepNo)
	if err != nil {
		return dbErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	s, err := loadStep(ctx, db, key, false)
	if err != nil {
		return dbErr(err)
	}
	if s.found && s.status == "committed" {
		return nil
	}
	return actErr(string(contracts.CodeConflict), "step not committable")
}
