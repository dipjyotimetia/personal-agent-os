package actionledger

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/audit"
	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/outbox"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// Safe domain errors (no payload).
var (
	ErrNotFound      = contracts.NewError(contracts.CodeNotFound, "action not found")
	ErrNotClaimable  = contracts.NewError(contracts.CodeConflict, "action is not claimable")
	ErrDigest        = contracts.NewError(contracts.CodeConflict, "action digest mismatch")
	ErrStale         = contracts.NewError(contracts.CodeConflict, "action invalidated")
	ErrHalted        = contracts.NewError(contracts.CodeHalted, "system halted")
	ErrMutationsOff  = contracts.NewError(contracts.CodeHalted, "mutations disabled")
	ErrExpired       = contracts.NewError(contracts.CodeExpired, "action expired")
	ErrFenceUnknown  = contracts.NewError(contracts.CodeUnavailable, "system state unavailable")
	ErrStaleAttempt  = contracts.NewError(contracts.CodeConflict, "stale attempt")
	ErrContradiction = contracts.NewError(contracts.CodeConflict, "contradictory evidence recorded for review")
	ErrInvalid       = contracts.NewError(contracts.CodeInvalid, "invalid ledger request")
)

// Row is the authoritative stored action.
type Row struct {
	ID, OwnerID, RunID, CapabilityID contracts.UUID
	StepNo                           int32
	Ordinal                          int
	ToolVersion                      int64
	AccountID                        *contracts.UUID
	Operation                        string
	Destination                      contracts.Target
	SideEffect, ApprovalFloor        string
	RetryClass                       string
	Labels                           contracts.LabelEnvelope
	Canonical                        []byte
	Digest                           contracts.Digest
	State                            State
	Revision                         int64
	PolicyRevision                   int64
	Fence                            contracts.Fence
	ExpiresAt                        time.Time
	AuthorizationRevision            int64
	AttemptCount                     int
	LatestAttemptID                  *contracts.UUID
	EvidenceRef                      *contracts.UUID
	ExternalRef                      *string
	ReasonCode                       *string
}

// NeedsApproval reports whether the action requires a consumed exact
// approval before its single attempt.
func (r Row) NeedsApproval() bool { return r.ApprovalFloor != "none" }

const rowColumns = `id, owner_id, run_id, step_no, ordinal, capability_id, tool_version, account_id, operation,
	destination, side_effect, approval_floor, retry_class, labels, canonical, digest, state, revision, policy_revision,
	restore_epoch, halt_generation, expires_at, authorization_revision, attempt_count, latest_attempt_id, evidence_ref,
	external_ref, reason_code`

type scanner interface{ Scan(dest ...any) error }

func parseOpt(s *string) (*contracts.UUID, error) {
	if s == nil {
		return nil, nil
	}
	u, err := contracts.ParseUUID(*s)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func scanRow(sc scanner) (Row, error) {
	var r Row
	var id, owner, run, capID string
	var account, latest, evidence *string
	var dest, labels, digest []byte
	var state string
	err := sc.Scan(&id, &owner, &run, &r.StepNo, &r.Ordinal, &capID, &r.ToolVersion, &account, &r.Operation, &dest,
		&r.SideEffect, &r.ApprovalFloor, &r.RetryClass, &labels, &r.Canonical, &digest, &state, &r.Revision,
		&r.PolicyRevision, &r.Fence.RestoreEpoch, &r.Fence.HaltGeneration, &r.ExpiresAt, &r.AuthorizationRevision,
		&r.AttemptCount, &latest, &evidence, &r.ExternalRef, &r.ReasonCode)
	if store.IsNoRows(err) {
		return Row{}, ErrNotFound
	}
	if err != nil {
		return Row{}, err
	}
	bad := errors.New("actionledger: invalid stored action")
	var perr error
	if r.ID, perr = contracts.ParseUUID(id); perr != nil {
		return Row{}, bad
	}
	if r.OwnerID, perr = contracts.ParseUUID(owner); perr != nil {
		return Row{}, bad
	}
	if r.RunID, perr = contracts.ParseUUID(run); perr != nil {
		return Row{}, bad
	}
	if r.CapabilityID, perr = contracts.ParseUUID(capID); perr != nil {
		return Row{}, bad
	}
	if r.AccountID, perr = parseOpt(account); perr != nil {
		return Row{}, bad
	}
	if r.LatestAttemptID, perr = parseOpt(latest); perr != nil {
		return Row{}, bad
	}
	if r.EvidenceRef, perr = parseOpt(evidence); perr != nil {
		return Row{}, bad
	}
	if json.Unmarshal(dest, &r.Destination) != nil || json.Unmarshal(labels, &r.Labels) != nil || len(digest) != 32 {
		return Row{}, bad
	}
	r.Digest = contracts.Digest(digest)
	r.State = State(state)
	r.ExpiresAt = r.ExpiresAt.UTC()
	// Defence in depth (also a DB CHECK): stored bytes match the digest.
	if contracts.SHA256(r.Canonical) != r.Digest {
		return Row{}, bad
	}
	return r, nil
}

// GetTx reads an action (no lock).
func GetTx(ctx context.Context, db store.DBTX, id contracts.UUID) (Row, error) {
	return scanRow(db.QueryRow(ctx, `SELECT `+rowColumns+` FROM actions WHERE id = $1`, id.String()))
}

// LockTx reads and row-locks an action (FOR UPDATE). In the lock order it
// comes after the fence and before approvals.
func LockTx(ctx context.Context, tx store.DBTX, id contracts.UUID) (Row, error) {
	return scanRow(tx.QueryRow(ctx, `SELECT `+rowColumns+` FROM actions WHERE id = $1 FOR UPDATE`, id.String()))
}

// CreateTx inserts a canonical action in state proposed inside tx.
// proposalRef is the committed model response artifact the proposal came
// from; labels are the labels of that response (derived, untrusted if any
// ancestor was untrusted).
func CreateTx(ctx context.Context, tx store.DBTX, a CanonicalAction, proposalRef contracts.UUID, labels contracts.LabelEnvelope) (Row, error) {
	b, d, err := a.Encode()
	if err != nil || proposalRef.Validate() != nil || labels.Validate() != nil {
		return Row{}, ErrInvalid
	}
	dest, _ := json.Marshal(a.Destination)
	lj, _ := json.Marshal(labels)
	var account any
	if a.AccountID != nil {
		account = a.AccountID.String()
	}
	exp := a.ExpiresAt.UTC().Truncate(time.Microsecond)
	_, err = tx.Exec(ctx, `INSERT INTO actions (id, owner_id, run_id, step_no, ordinal, capability_id, tool_version,
			account_id, operation, destination, side_effect, approval_floor, retry_class, proposal_ref, labels, canonical,
			digest, canonical_encoding_version, idempotency_key, state, revision, policy_revision, restore_epoch,
			halt_generation, expires_at, authorization_revision, attempt_count)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, 'proposed', 1,
			$20, $21, $22, $23, 1, 0)`,
		a.ID.String(), a.OwnerID.String(), a.Key.RunID.String(), a.Key.StepNo, a.Key.Ordinal, a.CapabilityID.String(),
		a.Version, account, a.Operation, dest, a.SideEffect, a.ApprovalFloor, a.RetryClass, proposalRef.String(), lj, b,
		d[:], EncodingVersion, IdempotencyKey(a.ID), a.PolicyRevision, a.Fence.RestoreEpoch, a.Fence.HaltGeneration, exp)
	if err != nil {
		return Row{}, err
	}
	return LockTx(ctx, tx, a.ID)
}

// EventMeta identifies who made a transition (audit/outbox metadata).
type EventMeta struct {
	CorrelationID contracts.UUID
	ActorRole     string // audit.RoleAPI or audit.RoleBroker
	ActorID       *contracts.UUID
	Fence         contracts.Fence // fence captured into the outbox row
}

func (m EventMeta) withDefaults(r Row) EventMeta {
	if m.CorrelationID.IsZero() {
		m.CorrelationID = contracts.NewV7()
	}
	if m.ActorRole == "" {
		m.ActorRole = audit.RoleBroker
	}
	if m.Fence == (contracts.Fence{}) {
		m.Fence = r.Fence
	}
	return m
}

// emitTx appends the audit row and the ID-only state outbox event for a
// committed-together transition (lock order tail: audit head -> outbox).
func emitTx(ctx context.Context, tx store.DBTX, r Row, to State, reason string, m EventMeta) error {
	if reason == "" {
		reason = string(to)
	}
	if _, err := audit.AppendTx(ctx, tx, audit.SafeEvent{
		OwnerID: r.OwnerID, ActorID: m.ActorID, ActorRole: m.ActorRole, Action: "action." + string(to),
		TargetType: "action", TargetID: r.ID, ReasonCode: reason, CorrelationID: m.CorrelationID,
		PolicyRevision: &r.PolicyRevision, Details: map[string]string{"from": string(r.State)},
	}); err != nil {
		return err
	}
	return outbox.InsertTx(ctx, tx, outbox.EventActionState, contracts.EventEnvelope{
		EventID: contracts.NewV7(), SchemaVersion: contracts.EnvelopeSchemaVersion, OwnerID: r.OwnerID,
		AggregateID: r.ID, Revision: r.Revision + 1, CorrelationID: m.CorrelationID,
		OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Labels: r.Labels,
	}, m.Fence)
}

// TransitionTx CASes the locked row r (from LockTx in the same tx) to
// state `to` with a reason code, and appends audit + outbox. It only
// handles transitions that do not touch attempts or evidence.
func TransitionTx(ctx context.Context, tx store.DBTX, r Row, to State, reason string, m EventMeta) (Row, error) {
	if !CanTransition(r.State, to) || to == StateDispatching || to == StateConfirmed || to == StateRejected ||
		to == StateUnknown || to == StateManualReview {
		return Row{}, ErrNotClaimable
	}
	m = m.withDefaults(r)
	var rc any
	if reason != "" {
		rc = reason
	}
	tag, err := tx.Exec(ctx, `UPDATE actions SET state = $3, revision = revision + 1, reason_code = COALESCE($4, reason_code),
		updated_at = now() WHERE id = $1 AND revision = $2 AND state = $5`, r.ID.String(), r.Revision, string(to), rc, string(r.State))
	if err != nil {
		return Row{}, err
	}
	if tag.RowsAffected() != 1 {
		return Row{}, ErrNotClaimable
	}
	if err := emitTx(ctx, tx, r, to, reason, m); err != nil {
		return Row{}, err
	}
	r.State, r.Revision = to, r.Revision+1
	return r, nil
}

// ApprovalConsumer is the PA-07 exact internal consume port used inside
// the claim transaction (approvals.Service implements it). ConsumeTx must
// lock and consume exactly the approval of (actionID, authRevision) whose
// digest and fence equal the arguments, or fail without side effects.
// RevokeForActionTx revokes live approvals of an invalidated action.
type ApprovalConsumer interface {
	ConsumeTx(ctx context.Context, tx store.DBTX, actionID contracts.UUID, authRevision int64, digest contracts.Digest, fence contracts.Fence) (contracts.UUID, error)
	RevokeForActionTx(ctx context.Context, tx store.DBTX, actionID contracts.UUID, reason string) error
}

// Revalidator re-checks current authority inside the claim transaction
// (current manifest/review/catalog, current policy revision, bound
// attachments). It returns a non-empty safe reason to invalidate the action.
type Revalidator func(ctx context.Context, tx store.DBTX, r Row) (reason string, err error)

// Ledger performs claims and outcome recording as pa_broker.
type Ledger struct {
	DB        store.Pool // pa_broker
	Approvals ApprovalConsumer
	// LeaseTTL bounds the action-scoped capability lease (default 2m, max 15m).
	LeaseTTL time.Duration
	Now      func() time.Time
}

func (l *Ledger) now() time.Time {
	if l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

// Attempt is a committed claim: the single authorized attempt of an action.
type Attempt struct {
	ID              contracts.UUID
	ActionID        contracts.UUID
	OwnerID         contracts.UUID
	AttemptNo       int
	AuthorizationID *contracts.UUID
	LeaseID         contracts.UUID
	LeaseExpiresAt  time.Time
	Digest          contracts.Digest
	Fence           contracts.Fence
}

// ClaimRequest names the action, the exact digest the dispatcher will send
// and the authorization revision it was approved under.
type ClaimRequest struct {
	ActionID              contracts.UUID
	ExpectedDigest        contracts.Digest
	AuthorizationRevision int64
	CorrelationID         contracts.UUID
	Revalidate            Revalidator
}

// Claim atomically (one transaction, committed before any network I/O):
//
//  1. locks the system fence (FOR SHARE): halted, mutation-disabled or
//     unreadable => no claim;
//  2. locks the action: only `authorized` is claimable (dispatching =>
//     concurrent claim lost; unknown/manual_review => no blind retry);
//  3. verifies the expected digest and authorization revision; a stale
//     fence, passed expiry or a Revalidate reason (manifest drift, policy
//     change) durably invalidates the action and revokes its approvals in
//     the same committed transaction, and the claim fails;
//  4. consumes the exact approval (PA-07 ConsumeTx; skipped only for
//     approval_floor none read/scratch capabilities);
//  5. issues the action-scoped capability lease, inserts the attempt,
//     CASes the action to dispatching;
//  6. appends audit and the outbox event.
//
// Exactly one of any number of concurrent Claim calls can succeed.
func (l *Ledger) Claim(ctx context.Context, req ClaimRequest) (Attempt, error) {
	if l == nil || l.DB == nil {
		return Attempt{}, ErrFenceUnknown
	}
	if req.ActionID.Validate() != nil || req.ExpectedDigest.Validate() != nil || req.AuthorizationRevision < 1 {
		return Attempt{}, ErrInvalid
	}
	if req.CorrelationID.IsZero() {
		req.CorrelationID = contracts.NewV7()
	}
	ttl := l.LeaseTTL
	if ttl <= 0 || ttl > 15*time.Minute {
		ttl = 2 * time.Minute
	}
	var att Attempt
	var deny error // committed invalidation: commit, then report
	err := store.InTx(ctx, l.DB, func(tx store.DBTX) error {
		// 1. Fence.
		st, err := systemstate.LockShareTx(ctx, tx)
		if err != nil {
			return ErrFenceUnknown
		}
		if st.Halted {
			return ErrHalted
		}
		// 2. Action.
		r, err := LockTx(ctx, tx, req.ActionID)
		if err != nil {
			return err
		}
		if r.State != StateAuthorized {
			return ErrNotClaimable
		}
		if (r.SideEffect != "read" && r.SideEffect != "scratch" && r.SideEffect != "private_read") && !st.MutationEnabled {
			return ErrMutationsOff
		}
		// 3. Exactness and current authority.
		if req.ExpectedDigest != r.Digest || req.AuthorizationRevision != r.AuthorizationRevision {
			return ErrDigest
		}
		meta := EventMeta{CorrelationID: req.CorrelationID, ActorRole: audit.RoleBroker, Fence: st.Fence()}
		invalidate := func(to State, reason string, report error) error {
			if l.Approvals != nil {
				if err := l.Approvals.RevokeForActionTx(ctx, tx, r.ID, reason); err != nil {
					return err
				}
			}
			if _, err := TransitionTx(ctx, tx, r, to, reason, meta); err != nil {
				return err
			}
			deny = report
			return nil
		}
		if r.Fence.StaleAgainst(st.Fence()) {
			return invalidate(StateCancelled, "stale_fence", ErrStale)
		}
		if !l.now().Before(r.ExpiresAt) {
			return invalidate(StateExpired, "action_expired", ErrExpired)
		}
		if req.Revalidate != nil {
			reason, err := req.Revalidate(ctx, tx, r)
			if err != nil {
				return err
			}
			if reason != "" {
				return invalidate(StateCancelled, reason, ErrStale)
			}
		}
		// 4. Exact approval.
		var authID *contracts.UUID
		if r.NeedsApproval() {
			if l.Approvals == nil {
				return ErrNotClaimable
			}
			id, err := l.Approvals.ConsumeTx(ctx, tx, r.ID, r.AuthorizationRevision, r.Digest, st.Fence())
			if err != nil {
				return err
			}
			authID = &id
		}
		// 5. Lease, attempt, dispatching CAS.
		now := l.now()
		leaseID, attemptID := contracts.NewV7(), contracts.NewV7()
		exp := now.Add(ttl).Truncate(time.Microsecond)
		if r.ExpiresAt.Before(exp) {
			exp = r.ExpiresAt
		}
		if !exp.After(now) {
			return ErrExpired
		}
		scope, _ := json.Marshal(contracts.Scope{OwnerID: r.OwnerID, AccountID: r.AccountID, ResourceIDs: []string{},
			Purpose: "action.dispatch", CapabilityIDs: []contracts.UUID{r.CapabilityID}, Deadline: exp})
		var account any
		if r.AccountID != nil {
			account = r.AccountID.String()
		}
		if _, err := tx.Exec(ctx, `INSERT INTO capability_leases (id, owner_id, run_id, action_id, capability_id, version,
				account_id, scope, restore_epoch, halt_generation, issued_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			leaseID.String(), r.OwnerID.String(), r.RunID.String(), r.ID.String(), r.CapabilityID.String(), r.ToolVersion,
			account, scope, r.Fence.RestoreEpoch, r.Fence.HaltGeneration, now.Truncate(time.Microsecond), exp); err != nil {
			return err
		}
		var authArg, authRev any
		if authID != nil {
			authArg, authRev = authID.String(), r.AuthorizationRevision
		}
		no := r.AttemptCount + 1
		if _, err := tx.Exec(ctx, `INSERT INTO action_attempts (id, owner_id, action_id, attempt_no, authorization_id,
				authorization_revision, lease_id, request_digest, restore_epoch, halt_generation, state)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'dispatching')`,
			attemptID.String(), r.OwnerID.String(), r.ID.String(), no, authArg, authRev, leaseID.String(), r.Digest[:],
			r.Fence.RestoreEpoch, r.Fence.HaltGeneration); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE actions SET state = 'dispatching', revision = revision + 1,
				attempt_count = attempt_count + 1, latest_attempt_id = $3, updated_at = now()
			WHERE id = $1 AND revision = $2 AND state = 'authorized'`, r.ID.String(), r.Revision, attemptID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotClaimable
		}
		// 6. Audit + outbox.
		if err := emitTx(ctx, tx, r, StateDispatching, "claimed", meta); err != nil {
			return err
		}
		att = Attempt{ID: attemptID, ActionID: r.ID, OwnerID: r.OwnerID, AttemptNo: no, AuthorizationID: authID,
			LeaseID: leaseID, LeaseExpiresAt: exp, Digest: r.Digest, Fence: r.Fence}
		return nil
	})
	if err != nil {
		return Attempt{}, err
	}
	if deny != nil {
		return Attempt{}, deny
	}
	return att, nil
}

// MarkSendStarted durably records, before the first byte is sent, that the
// external request is about to start (a crash after this point may have
// reached the provider). Only a dispatching attempt with a live lease.
func (l *Ledger) MarkSendStarted(ctx context.Context, a Attempt) error {
	if l == nil || l.DB == nil {
		return ErrFenceUnknown
	}
	return store.InTx(ctx, l.DB, func(tx store.DBTX) error {
		tag, err := tx.Exec(ctx, `UPDATE action_attempts SET external_request_started_at = now()
			WHERE id = $1 AND action_id = $2 AND state = 'dispatching' AND external_request_started_at IS NULL`,
			a.ID.String(), a.ActionID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrStaleAttempt
		}
		return nil
	})
}

// Observation kinds and sources (reconciliation_observations CHECKs).
const (
	ObsEffect       = "effect"
	ObsNoEffect     = "no_effect"
	ObsInconclusive = "inconclusive"

	SourceProviderResponse = "provider_response"
	SourceProviderQuery    = "provider_query"
	SourceOwnerManual      = "owner_manual"
)

// Observation is read-only evidence about an attempt. Evidence holds safe
// identifier-like values only (receipt IDs, status codes).
type Observation struct {
	Kind           string
	Source         string
	AdapterVersion string
	Evidence       map[string]string
	ActorID        *contracts.UUID
}

func (o Observation) valid() bool {
	switch o.Kind {
	case ObsEffect, ObsNoEffect, ObsInconclusive:
	default:
		return false
	}
	switch o.Source {
	case SourceProviderResponse, SourceProviderQuery:
		if o.ActorID != nil {
			return false
		}
	case SourceOwnerManual:
		if o.ActorID == nil {
			return false
		}
	default:
		return false
	}
	if len(o.Evidence) > 16 || o.AdapterVersion == "" {
		return false
	}
	for k, v := range o.Evidence {
		if k == "" || len(k) > 64 || len(v) > 200 {
			return false
		}
	}
	return true
}

func insertObservationTx(ctx context.Context, tx store.DBTX, r Row, attemptID contracts.UUID, o Observation) (contracts.UUID, error) {
	if !o.valid() {
		return contracts.UUID{}, ErrInvalid
	}
	ev := map[string]string{}
	for k, v := range o.Evidence {
		ev[k] = v
	}
	cb, err := canonical.Marshal(ev)
	if err != nil {
		return contracts.UUID{}, ErrInvalid
	}
	d := sha256.Sum256(cb)
	evj, _ := json.Marshal(ev)
	id := contracts.NewV7()
	var actor any
	if o.ActorID != nil {
		actor = o.ActorID.String()
	}
	_, err = tx.Exec(ctx, `INSERT INTO reconciliation_observations (id, owner_id, action_id, attempt_id, observation,
		evidence, evidence_digest, source, adapter_version, actor_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id.String(), r.OwnerID.String(), r.ID.String(), attemptID.String(), o.Kind, evj, d[:], o.Source,
		o.AdapterVersion, actor)
	return id, err
}

// Outcome is a definitive result with evidence: confirmed (effect) or
// rejected (definite no effect).
type Outcome struct {
	State       State
	Observation Observation
	ExternalRef string
}

// Finish records a definitive outcome for attempt a. It requires evidence
// (confirmed => effect, rejected => no_effect observation). A stale attempt
// (not the action's latest, or no longer dispatching/unknown) cannot
// overwrite evidence. Late consistent evidence may resolve the same
// attempt after it was marked unknown; contradictory evidence for a final
// action is recorded and reported, never applied.
func (l *Ledger) Finish(ctx context.Context, a Attempt, out Outcome) error {
	if (out.State != StateConfirmed && out.State != StateRejected) ||
		(out.State == StateConfirmed) != (out.Observation.Kind == ObsEffect) ||
		(out.State == StateRejected) != (out.Observation.Kind == ObsNoEffect) || !out.Observation.valid() ||
		out.Observation.Source == SourceOwnerManual {
		return ErrInvalid
	}
	return l.resolve(ctx, a.ActionID, a.ID, out, "")
}

// ManualResolve records the owner's manual observation of a manual_review
// action and resolves it (PA-06-A07 "manual observation audited"). db must
// belong to pa_api; auth is the verified owner. The attempt row keeps its
// unknown state (only the broker writes attempts); the action carries the
// owner_manual observation as evidence and the audit row names the actor.
func ManualResolve(ctx context.Context, db store.Pool, auth contracts.AuthContext, actionID contracts.UUID, effect bool, evidenceCode string) error {
	if auth.Validate() != nil || auth.Principal.Role != contracts.RoleOwner || !identOK(evidenceCode) {
		return ErrInvalid
	}
	var attemptID contracts.UUID
	err := store.InTx(ctx, db, func(tx store.DBTX) error {
		r, err := GetTx(ctx, tx, actionID)
		if err != nil {
			return err
		}
		if r.OwnerID != auth.Principal.OwnerID {
			return ErrNotFound
		}
		if r.State != StateManualReview || r.LatestAttemptID == nil {
			return ErrNotClaimable
		}
		attemptID = *r.LatestAttemptID
		return nil
	})
	if err != nil {
		return err
	}
	actor := auth.Principal.SubjectID
	o := Observation{Kind: ObsNoEffect, Source: SourceOwnerManual, AdapterVersion: "owner.manual.v1",
		Evidence: map[string]string{"owner_evidence": evidenceCode}, ActorID: &actor}
	out := Outcome{State: StateRejected, Observation: o}
	if effect {
		out.State, out.Observation.Kind = StateConfirmed, ObsEffect
	}
	l := &Ledger{DB: db}
	return l.resolve(ctx, actionID, attemptID, out, "")
}

// resolve applies a definitive outcome (or, with out.State == "", records
// an inconclusive observation and escalates to manual_review after
// maxInconclusive) to the attempt.
func (l *Ledger) resolve(ctx context.Context, actionID, attemptID contracts.UUID, out Outcome, escalateReason string) error {
	if l == nil || l.DB == nil {
		return ErrFenceUnknown
	}
	var report error
	err := store.InTx(ctx, l.DB, func(tx store.DBTX) error {
		r, err := LockTx(ctx, tx, actionID)
		if err != nil {
			return err
		}
		if r.LatestAttemptID == nil || *r.LatestAttemptID != attemptID {
			return ErrStaleAttempt
		}
		meta := EventMeta{ActorRole: audit.RoleBroker, ActorID: out.Observation.ActorID}
		if out.Observation.Source == SourceOwnerManual {
			meta.ActorRole = audit.RoleAPI
		}
		switch {
		case r.State.Final():
			// Already final: record the observation; if it contradicts the
			// final outcome, escalate visibly (no silent overwrite).
			if _, err := insertObservationTx(ctx, tx, r, attemptID, out.Observation); err != nil {
				return err
			}
			if out.State != "" && out.State != r.State {
				if _, err := audit.AppendTx(ctx, tx, audit.SafeEvent{OwnerID: r.OwnerID, ActorRole: meta.ActorRole,
					ActorID: meta.ActorID, Action: "action.evidence_contradiction", TargetType: "action", TargetID: r.ID,
					ReasonCode: "contradictory_evidence", CorrelationID: contracts.NewV7()}); err != nil {
					return err
				}
				report = ErrContradiction
			}
			return nil
		case r.State != StateDispatching && r.State != StateUnknown && r.State != StateManualReview:
			return ErrStaleAttempt
		case out.Observation.Source == SourceOwnerManual && r.State != StateManualReview:
			return ErrNotClaimable
		}
		obsID, err := insertObservationTx(ctx, tx, r, attemptID, out.Observation)
		if err != nil {
			return err
		}
		if out.State == "" { // inconclusive
			if escalateReason == "" || r.State == StateManualReview {
				return nil
			}
			if r.State == StateDispatching {
				return ErrStaleAttempt
			}
			return l.setState(ctx, tx, r, StateManualReview, escalateReason, nil, "", meta)
		}
		if out.Observation.Source != SourceOwnerManual {
			tag, err := tx.Exec(ctx, `UPDATE action_attempts SET state = $2,
					finished_at = COALESCE(finished_at, now()), external_ref = COALESCE(external_ref, $3)
				WHERE id = $1 AND state IN ('dispatching', 'unknown')`, attemptID.String(), string(out.State), nullStr(out.ExternalRef))
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrStaleAttempt
			}
		}
		return l.setState(ctx, tx, r, out.State, string(out.State), &obsID, out.ExternalRef, meta)
	})
	if err != nil {
		return err
	}
	return report
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (l *Ledger) setState(ctx context.Context, tx store.DBTX, r Row, to State, reason string, evidence *contracts.UUID,
	externalRef string, meta EventMeta) error {
	if !CanTransition(r.State, to) {
		return ErrStaleAttempt
	}
	var ev any
	if evidence != nil {
		ev = evidence.String()
	}
	tag, err := tx.Exec(ctx, `UPDATE actions SET state = $3, revision = revision + 1, reason_code = $4,
			evidence_ref = COALESCE($5, evidence_ref), external_ref = COALESCE(external_ref, $6), updated_at = now()
		WHERE id = $1 AND revision = $2`, r.ID.String(), r.Revision, string(to), reason, ev, nullStr(externalRef))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrStaleAttempt
	}
	return emitTx(ctx, tx, r, to, reason, meta.withDefaults(r))
}

// MarkUnknown records that attempt a's external outcome is unknown (crash
// after claim, timeout, transport error, 5xx, ambiguous response). It is
// never inferred as success or failure and never retried; reconciliation
// observes it. A no-op if the attempt was already resolved.
func (l *Ledger) MarkUnknown(ctx context.Context, a Attempt, reason string) error {
	if l == nil || l.DB == nil {
		return ErrFenceUnknown
	}
	if !identOK(reason) {
		return ErrInvalid
	}
	return store.InTx(ctx, l.DB, func(tx store.DBTX) error {
		r, err := LockTx(ctx, tx, a.ActionID)
		if err != nil {
			return err
		}
		if r.LatestAttemptID == nil || *r.LatestAttemptID != a.ID {
			return ErrStaleAttempt
		}
		if r.State != StateDispatching {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE action_attempts SET state = 'unknown', finished_at = now(), error_class = $2
			WHERE id = $1 AND state = 'dispatching'`, a.ID.String(), reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrStaleAttempt
		}
		return l.setState(ctx, tx, r, StateUnknown, reason, nil, "", EventMeta{ActorRole: audit.RoleBroker})
	})
}

func identOK(s string) bool {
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

// MarkStaleUnknown is the watchdog: every attempt still dispatching after
// olderThan (crashed or hung dispatcher) becomes unknown with reason
// watchdog_stale. It cannot authorize anything. Returns the count marked.
func (l *Ledger) MarkStaleUnknown(ctx context.Context, olderThan time.Duration) (int, error) {
	if l == nil || l.DB == nil {
		return 0, ErrFenceUnknown
	}
	rows, err := l.DB.Query(ctx, `SELECT id, action_id, owner_id FROM action_attempts
		WHERE state = 'dispatching' AND started_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
	if err != nil {
		return 0, err
	}
	var stale []Attempt
	for rows.Next() {
		var id, act, owner string
		if err := rows.Scan(&id, &act, &owner); err != nil {
			rows.Close()
			return 0, err
		}
		a := Attempt{}
		a.ID, _ = contracts.ParseUUID(id)
		a.ActionID, _ = contracts.ParseUUID(act)
		a.OwnerID, _ = contracts.ParseUUID(owner)
		stale = append(stale, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, a := range stale {
		if err := l.MarkUnknown(ctx, a, "watchdog_stale"); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// AttemptOf returns the latest attempt of an action (for reconciliation
// and crash recovery). ok=false if the action was never claimed.
func AttemptOf(ctx context.Context, db store.DBTX, actionID contracts.UUID) (Attempt, *time.Time, string, bool, error) {
	var id, owner, lease string
	var auth *string
	var started *time.Time
	var state string
	var digest []byte
	var a Attempt
	err := db.QueryRow(ctx, `SELECT t.id, t.owner_id, t.attempt_no, t.authorization_id, t.lease_id, t.request_digest,
			t.restore_epoch, t.halt_generation, t.external_request_started_at, t.state, l.expires_at
		FROM actions x JOIN action_attempts t ON t.id = x.latest_attempt_id
		JOIN capability_leases l ON l.id = t.lease_id WHERE x.id = $1`, actionID.String()).
		Scan(&id, &owner, &a.AttemptNo, &auth, &lease, &digest, &a.Fence.RestoreEpoch, &a.Fence.HaltGeneration, &started, &state, &a.LeaseExpiresAt)
	if store.IsNoRows(err) {
		return Attempt{}, nil, "", false, nil
	}
	if err != nil {
		return Attempt{}, nil, "", false, err
	}
	a.ActionID = actionID
	a.ID, _ = contracts.ParseUUID(id)
	a.OwnerID, _ = contracts.ParseUUID(owner)
	a.LeaseID, _ = contracts.ParseUUID(lease)
	if a.AuthorizationID, err = parseOpt(auth); err != nil || len(digest) != 32 {
		return Attempt{}, nil, "", false, ErrInvalid
	}
	a.Digest = contracts.Digest(digest)
	return a, started, state, true, nil
}

// Observe applies a reconciliation observation to the latest attempt of
// an unknown/manual_review action: effect => confirmed, definitive
// no_effect => rejected, inconclusive => recorded, escalated to
// manual_review when escalate is true.
func (l *Ledger) Observe(ctx context.Context, actionID, attemptID contracts.UUID, o Observation, escalate bool) error {
	out := Outcome{Observation: o}
	switch o.Kind {
	case ObsEffect:
		out.State = StateConfirmed
		out.ExternalRef = o.Evidence["receipt_id"]
	case ObsNoEffect:
		out.State = StateRejected
	case ObsInconclusive:
	default:
		return ErrInvalid
	}
	if !o.valid() {
		return ErrInvalid
	}
	reason := ""
	if escalate {
		reason = "reconciliation_inconclusive"
	}
	return l.resolve(ctx, actionID, attemptID, out, reason)
}
