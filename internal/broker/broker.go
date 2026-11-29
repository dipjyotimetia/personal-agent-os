// Package broker is the PA-05 trusted action broker for G0 (W0-03): the
// only role that turns untrusted model tool proposals into typed canonical
// actions, requests exact approvals, claims, injects (mock) credentials and
// dispatches through an adapter, and reconciles unknown outcomes. It runs as
// the pa_broker database role; the worker has no privilege on any ledger or
// approval table and reaches the broker only through ActionPort.
//
// Dispatch (PA-05 "Dispatch algorithm"): re-read the canonical action by ID
// (never caller args), revalidate current manifest/review/catalog, policy
// revision and attachments inside the claim transaction, consume the exact
// approval and claim atomically (actionledger.Claim), commit, re-check the
// fence immediately before I/O, verify the action-bound lease, record that
// the send is starting, then perform exactly one adapter call without
// retry. A definitive response with evidence finishes the attempt; anything
// else is unknown and is only ever resolved by read-only reconciliation.
package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/approvals"
	"github.com/dipjyotimetia/personal-agent-os/internal/audit"
	"github.com/dipjyotimetia/personal-agent-os/internal/capabilities"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/reconciliation"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// MaxProposals bounds one step's proposals; MaxProposalBytes the raw batch.
const (
	MaxProposals     = 16
	MaxProposalBytes = 64 << 10
)

// Safe deny reasons recorded in policy_decisions (besides capabilities.Reason*).
const (
	ReasonProposalMalformed = "proposal_malformed"
	ReasonDuplicateOrdinal  = "duplicate_ordinal"
	ReasonTargetNotAllowed  = "target_not_allowed"
	ReasonAccountMismatch   = "account_mismatch"
	ReasonAttachmentUnknown = "attachment_unknown"
	ReasonPreconditionBad   = "precondition_invalid"
	ReasonPolicyStale       = "policy_revision_stale"
	ReasonFenceStale        = "fence_stale"
	ReasonRunNotActive      = "run_not_active"
	ReasonManifestChanged   = "manifest_changed"
	ReasonPolicyChanged     = "policy_changed"
)

// Errors.
var (
	ErrMisconfigured = errors.New("broker: missing dependency")
	ErrConflict      = contracts.NewError(contracts.CodeConflict, "action not dispatchable")
	ErrLease         = contracts.NewError(contracts.CodeForbidden, "capability lease invalid for this action")
	ErrInvalid       = contracts.NewError(contracts.CodeInvalid, "invalid broker request")
	ErrUnavailable   = contracts.NewError(contracts.CodeUnavailable, "broker state unavailable")
)

// ToolProposal is the untrusted model-proposed call (PA-05 ToolProposal).
// Args are inline bytes because PA-17 blob storage does not exist yet; they
// are parsed only by the reviewed capability schema and bound by digest.
type ToolProposal struct {
	CapabilityID  contracts.UUID    `json:"capability_id"`
	Ordinal       int               `json:"ordinal"`
	Target        contracts.Target  `json:"target"`
	AccountID     *contracts.UUID   `json:"account_id,omitempty"`
	Args          json.RawMessage   `json:"args"`
	AttachmentIDs []contracts.UUID  `json:"attachment_ids,omitempty"`
	Preconditions map[string]string `json:"preconditions,omitempty"`
}

// ProposalSource returns the raw (untrusted) tool proposals of a committed
// model response: a JSON array of ToolProposal. G0 provides only synthetic
// test sources; production wiring needs the PA-17 blob store and fails
// closed without a source.
type ProposalSource interface {
	Proposals(ctx context.Context, key contracts.StepKey, responseRef contracts.UUID) ([]byte, error)
}

// Credential is an opaque, broker-only transport credential bound to one
// lease. It is never returned to the worker, model, logs or history.
type Credential struct{ value string }

// NewCredential wraps a transport credential (for CredentialSource
// implementations only).
func NewCredential(v string) Credential { return Credential{value: v} }

// Value returns the credential for the transport layer (adapters only).
func (c Credential) Value() string { return c.value }

// String never reveals the credential.
func (Credential) String() string { return "[credential]" }

// LeaseBinding is the broker-verified lease an adapter call runs under.
type LeaseBinding struct {
	LeaseID, ActionID, CapabilityID contracts.UUID
	ProviderKey                     string
	ExpiresAt                       time.Time
}

// CredentialSource resolves the credential for a verified lease (PA-11
// broker-only handle). G0: synthetic mock credentials only.
type CredentialSource interface {
	ForLease(ctx context.Context, lease LeaseBinding) (Credential, error)
}

// ResultKind is the adapter's classification of one send.
type ResultKind int

const (
	// ResultUnknown: no definitive provider evidence (timeout, transport
	// error, 5xx, ambiguous or malformed response, adapter refusal).
	ResultUnknown ResultKind = iota
	// ResultApplied: definitive provider evidence that the effect applied.
	ResultApplied
	// ResultRejected: definitive provider evidence of no effect.
	ResultRejected
)

// Result is the outcome of one adapter Execute. Reason is a safe code.
type Result struct {
	Kind      ResultKind
	ReceiptID string
	Status    string
	Reason    string
}

// Adapter performs exactly one external call for a claimed action, with no
// automatic retry of any kind, and classifies the response.
type Adapter interface {
	Execute(ctx context.Context, a actionledger.CanonicalAction, providerKey string, cred Credential) Result
	reconciliation.Observer
}

// Checkpoints for fault injection (W0-03d fault matrix).
const (
	CheckpointPreClaim         = "preclaim"
	CheckpointPostClaim        = "postclaim"
	CheckpointPreSend          = "presend"
	CheckpointPostRemote       = "postremote"
	CheckpointAfterResultNoAck = "after_result_before_ack"
)

// Config configures the broker.
type Config struct {
	DB          store.Pool // pa_broker
	Catalog     capabilities.Catalog
	Adapter     Adapter
	Credentials CredentialSource
	// ApprovalTTL bounds background approvals (default 30m, max 24h).
	ApprovalTTL time.Duration
	LeaseTTL    time.Duration
	// SettleWindow / MaxInconclusive configure reconciliation.
	SettleWindow    time.Duration
	MaxInconclusive int
	// Fault, if set, is called at each checkpoint; a non-nil error aborts
	// Dispatch at that point exactly like a crash (no further writes).
	Fault func(checkpoint string, actionID contracts.UUID) error
	Now   func() time.Time
}

// Service is the broker.
type Service struct {
	cfg    Config
	ledger *actionledger.Ledger
	rec    *reconciliation.Reconciler
}

// New validates cfg.
func New(cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Catalog == nil || cfg.Adapter == nil || cfg.Credentials == nil {
		return nil, ErrMisconfigured
	}
	if cfg.ApprovalTTL <= 0 || cfg.ApprovalTTL > approvals.InteractiveApprovalTTL {
		cfg.ApprovalTTL = approvals.BackgroundApprovalTTL
	}
	l := &actionledger.Ledger{DB: cfg.DB, Approvals: approvals.Consumer{Now: cfg.Now}, LeaseTTL: cfg.LeaseTTL, Now: cfg.Now}
	return &Service{cfg: cfg, ledger: l, rec: &reconciliation.Reconciler{DB: cfg.DB, Ledger: l, Observer: cfg.Adapter,
		SettleWindow: cfg.SettleWindow, MaxInconclusive: cfg.MaxInconclusive, Now: cfg.Now}}, nil
}

// Ledger exposes the ledger (watchdog, tests).
func (s *Service) Ledger() *actionledger.Ledger { return s.ledger }

func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) fault(cp string, id contracts.UUID) error {
	if s.cfg.Fault == nil {
		return nil
	}
	return s.cfg.Fault(cp, id)
}

type runFacts struct {
	owner, bot     contracts.UUID
	status         string
	policyRevision int64
	fence          contracts.Fence
	deadline       time.Time
	labels         contracts.LabelEnvelope
}

func loadRun(ctx context.Context, db store.DBTX, runID contracts.UUID) (runFacts, error) {
	var f runFacts
	var owner, bot string
	var labels []byte
	err := db.QueryRow(ctx, `SELECT owner_id, bot_id, status, policy_revision, fence_epoch, halt_generation, deadline, labels
		FROM runs WHERE id = $1`, runID.String()).Scan(&owner, &bot, &f.status, &f.policyRevision, &f.fence.RestoreEpoch,
		&f.fence.HaltGeneration, &f.deadline, &labels)
	if store.IsNoRows(err) {
		return f, actionledger.ErrNotFound
	}
	if err != nil {
		return f, err
	}
	var e1, e2 error
	f.owner, e1 = contracts.ParseUUID(owner)
	f.bot, e2 = contracts.ParseUUID(bot)
	if e1 != nil || e2 != nil || json.Unmarshal(labels, &f.labels) != nil {
		return f, ErrUnavailable
	}
	return f, nil
}

func activePolicy(ctx context.Context, db store.DBTX, owner contracts.UUID) (int64, error) {
	var v int64
	err := db.QueryRow(ctx, `SELECT version FROM policy_revisions WHERE owner_id = $1 AND state = 'active'`, owner.String()).Scan(&v)
	if store.IsNoRows(err) {
		return 0, nil
	}
	return v, err
}

// stepMarkerID is the deterministic (UUIDv4-shaped) inbox event ID that
// marks a step's proposals as processed, making ProposeStep idempotent
// even when every proposal was denied.
func stepMarkerID(key contracts.StepKey) contracts.UUID {
	h := sha256.Sum256(append(append([]byte("pa.broker.proposals\x00"), key.RunID[:]...),
		byte(key.StepNo>>24), byte(key.StepNo>>16), byte(key.StepNo>>8), byte(key.StepNo)))
	var u contracts.UUID
	copy(u[:], h[:16])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return u
}

const inboxConsumerProposals = "broker.proposals"

func recordDecision(ctx context.Context, tx store.DBTX, owner, run contracts.UUID, capID *contracts.UUID, capVersion int64,
	effect contracts.Effect, reason string, policyRev int64, corr contracts.UUID) error {
	var c, v, p any
	if capID != nil {
		c, v = capID.String(), capVersion
	}
	if policyRev >= 1 {
		p = policyRev
	}
	_, err := tx.Exec(ctx, `INSERT INTO policy_decisions (id, owner_id, run_id, capability_id, capability_version, effect,
		reason_code, policy_revision, correlation_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		contracts.NewV7().String(), owner.String(), run.String(), c, v, string(effect), reason, p, corr.String())
	return err
}

// ProposeStep validates the raw proposals of a committed step response and
// persists typed canonical actions (one transaction, idempotent per step).
// Valid mutating proposals get a pending exact approval
// (awaiting_approval); approval_floor none read/scratch proposals become
// authorized; every rejected proposal records a deny decision and creates
// no action. Returns the created action IDs in ordinal order.
func (s *Service) ProposeStep(ctx context.Context, key contracts.StepKey, responseRef contracts.UUID, raw []byte) ([]contracts.UUID, error) {
	if key.Validate() != nil || responseRef.Validate() != nil {
		return nil, ErrInvalid
	}
	var ids []contracts.UUID
	err := store.InTx(ctx, s.cfg.DB, func(tx store.DBTX) error {
		ids = nil
		// Lock order: fence first.
		st, err := systemstate.LockShareTx(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if st.Halted {
			return actionledger.ErrHalted
		}
		// Serialize concurrent retries of the same step.
		marker := stepMarkerID(key)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, marker.String()); err != nil {
			return err
		}
		// The response must be the step's committed response (also on retry).
		var resp *string
		if err := tx.QueryRow(ctx, `SELECT response_ref FROM run_steps WHERE run_id = $1 AND step_no = $2`,
			key.RunID.String(), key.StepNo).Scan(&resp); err != nil {
			if store.IsNoRows(err) {
				return ErrConflict
			}
			return err
		}
		if resp == nil || *resp != responseRef.String() {
			return ErrConflict
		}
		var done bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM inbox WHERE consumer = $1 AND event_id = $2)`,
			inboxConsumerProposals, marker.String()).Scan(&done); err != nil {
			return err
		}
		if done {
			rows, err := tx.Query(ctx, `SELECT id FROM actions WHERE run_id = $1 AND step_no = $2 ORDER BY ordinal`,
				key.RunID.String(), key.StepNo)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				u, err := contracts.ParseUUID(id)
				if err != nil {
					return ErrUnavailable
				}
				ids = append(ids, u)
			}
			return rows.Err()
		}
		run, err := loadRun(ctx, tx, key.RunID)
		if err != nil {
			return err
		}
		var respLabels []byte
		if err := tx.QueryRow(ctx, `SELECT labels FROM artifacts WHERE owner_id = $1 AND id = $2`, run.owner.String(),
			responseRef.String()).Scan(&respLabels); err != nil {
			return err
		}
		var labels contracts.LabelEnvelope
		if json.Unmarshal(respLabels, &labels) != nil || labels.Validate() != nil {
			return ErrUnavailable
		}
		corr := contracts.NewV7()
		denyAll := func(reason string) error {
			return recordDecision(ctx, tx, run.owner, key.RunID, nil, 0, contracts.EffectDeny, reason, run.policyRevision, corr)
		}
		finish := func() error {
			_, err := tx.Exec(ctx, `INSERT INTO inbox (consumer, event_id) VALUES ($1, $2)`, inboxConsumerProposals, marker.String())
			return err
		}
		switch {
		case run.status != "running":
			if err := denyAll(ReasonRunNotActive); err != nil {
				return err
			}
			return finish()
		case run.fence.StaleAgainst(st.Fence()):
			if err := denyAll(ReasonFenceStale); err != nil {
				return err
			}
			return finish()
		}
		if pol, err := activePolicy(ctx, tx, run.owner); err != nil {
			return err
		} else if pol != run.policyRevision {
			if err := denyAll(ReasonPolicyStale); err != nil {
				return err
			}
			return finish()
		}
		var props []ToolProposal
		if len(raw) == 0 || len(raw) > MaxProposalBytes || contracts.DecodeStrict(bytes.NewReader(raw), &props) != nil ||
			len(props) > MaxProposals {
			if err := denyAll(ReasonProposalMalformed); err != nil {
				return err
			}
			return finish()
		}
		slices.SortStableFunc(props, func(a, b ToolProposal) int { return a.Ordinal - b.Ordinal })
		seen := map[int]bool{}
		for _, p := range props {
			id, reason, capID, capVer, err := s.proposeOne(ctx, tx, key, responseRef, run, labels, st.Fence(), p, seen)
			if err != nil {
				return err
			}
			if reason != "" {
				if err := recordDecision(ctx, tx, run.owner, key.RunID, capID, capVer, contracts.EffectDeny, reason,
					run.policyRevision, corr); err != nil {
					return err
				}
				continue
			}
			ids = append(ids, id)
		}
		return finish()
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Service) proposeOne(ctx context.Context, tx store.DBTX, key contracts.StepKey, responseRef contracts.UUID,
	run runFacts, labels contracts.LabelEnvelope, fence contracts.Fence, p ToolProposal, seen map[int]bool) (
	contracts.UUID, string, *contracts.UUID, int64, error) {
	none := contracts.UUID{}
	if p.Ordinal < 0 || p.Ordinal > 63 || p.CapabilityID.Validate() != nil {
		return none, ReasonProposalMalformed, nil, 0, nil
	}
	if seen[p.Ordinal] {
		return none, ReasonDuplicateOrdinal, nil, 0, nil
	}
	seen[p.Ordinal] = true
	res, err := capabilities.Resolve(ctx, tx, s.cfg.Catalog, run.owner, run.bot, p.CapabilityID)
	if reason, denied := capabilities.IsDenied(err); denied {
		return none, reason, nil, 0, nil
	}
	if err != nil {
		return none, "", nil, 0, err
	}
	m := res.Manifest
	capID := m.ID
	if p.Target.Validate() != nil || !m.HasTarget(p.Target) {
		return none, ReasonTargetNotAllowed, &capID, m.Version, nil
	}
	if (p.AccountID == nil) != (m.AccountID == nil) || (p.AccountID != nil && *p.AccountID != *m.AccountID) {
		return none, ReasonAccountMismatch, &capID, m.Version, nil
	}
	if len(p.Args) > m.Limits.MaxInputBytes {
		return none, capabilities.ReasonArgsTooLarge, &capID, m.Version, nil
	}
	args, err := res.Definition.Input.Parse(p.Args)
	if err != nil {
		var ae *capabilities.ErrArgs
		if errors.As(err, &ae) {
			return none, ae.Reason, &capID, m.Version, nil
		}
		return none, capabilities.ReasonArgsInvalid, &capID, m.Version, nil
	}
	var atts []contracts.Digest
	if len(p.AttachmentIDs) > 16 {
		return none, ReasonAttachmentUnknown, &capID, m.Version, nil
	}
	for _, aid := range p.AttachmentIDs {
		var d []byte
		err := tx.QueryRow(ctx, `SELECT blob_digest FROM artifacts WHERE owner_id = $1 AND id = $2
			AND state IN ('active', 'quarantine')`, run.owner.String(), aid.String()).Scan(&d)
		if store.IsNoRows(err) || (err == nil && len(d) != 32) {
			return none, ReasonAttachmentUnknown, &capID, m.Version, nil
		}
		if err != nil {
			return none, "", nil, 0, err
		}
		atts = append(atts, contracts.Digest(d))
	}
	// Truncate to the DB timestamptz precision (microseconds): the action row
	// stores expires_at truncated, and Linux clocks carry nanoseconds, so an
	// untruncated value would compare as later than the stored one.
	exp := s.now().Add(s.cfg.ApprovalTTL).UTC().Truncate(time.Microsecond)
	if run.deadline.Before(exp) {
		exp = run.deadline.UTC().Truncate(time.Microsecond)
	}
	if !exp.After(s.now()) {
		return none, ReasonRunNotActive, &capID, m.Version, nil
	}
	a := actionledger.CanonicalAction{
		ID: contracts.NewV7(), Key: actionledger.ActionKey{RunID: key.RunID, StepNo: key.StepNo, Ordinal: p.Ordinal},
		OwnerID: run.owner, CapabilityID: m.ID, AccountID: m.AccountID, Version: m.Version, Operation: m.Operation,
		Destination: p.Target, Args: args, AttachmentDigests: atts, Preconditions: p.Preconditions,
		PolicyRevision: run.policyRevision, Fence: fence, ExpiresAt: exp, SideEffect: string(m.SideEffect),
		ApprovalFloor: string(m.ApprovalFloor), RetryClass: string(m.RetryClass),
	}
	if a.Validate() != nil {
		return none, ReasonPreconditionBad, &capID, m.Version, nil
	}
	row, err := actionledger.CreateTx(ctx, tx, a, responseRef, labels)
	if err != nil {
		return none, "", nil, 0, err
	}
	meta := actionledger.EventMeta{ActorRole: audit.RoleBroker, Fence: fence}
	effect := contracts.EffectAsk
	if m.ApprovalFloor == capabilities.FloorNone {
		if _, err := actionledger.TransitionTx(ctx, tx, row, actionledger.StateAuthorized, "no_approval_required", meta); err != nil {
			return none, "", nil, 0, err
		}
		effect = contracts.EffectAllow
	} else {
		severity := "standard"
		if m.ApprovalFloor == capabilities.FloorWebAuthnUV {
			severity = "high_risk"
		}
		if _, err := approvals.RequestTx(ctx, tx, row, approvals.ApprovalRequest{ActionID: row.ID, Digest: row.Digest,
			PolicyRevision: row.PolicyRevision, Severity: severity, Purpose: "action.dispatch", ExpiresAt: exp}); err != nil {
			return none, "", nil, 0, err
		}
		if _, err := actionledger.TransitionTx(ctx, tx, row, actionledger.StateAwaitingApproval, "approval_requested", meta); err != nil {
			return none, "", nil, 0, err
		}
	}
	if err := recordDecision(ctx, tx, run.owner, key.RunID, &capID, m.Version, effect, "proposal_accepted",
		run.policyRevision, contracts.NewV7()); err != nil {
		return none, "", nil, 0, err
	}
	return row.ID, "", nil, 0, nil
}

// Decision returns the authoritative approval decision of an action
// (runtime ActionPort): ask while awaiting (deny once its expiry passed),
// allow once authorized, deny if denied/expired/cancelled.
func (s *Service) Decision(ctx context.Context, actionID contracts.UUID) (contracts.Decision, error) {
	r, err := actionledger.GetTx(ctx, s.cfg.DB, actionID)
	if err != nil {
		return contracts.Decision{}, err
	}
	e := actionledger.DecisionEffect(r.State)
	if e == contracts.EffectAsk && !s.now().Before(r.ExpiresAt) {
		e = contracts.EffectDeny
	}
	return contracts.Decision{Effect: e, ReasonCode: string(r.State), Revision: r.PolicyRevision}, nil
}

// Outcome is the action representation returned by Dispatch/Reconcile.
// UNKNOWN_EFFECT is a durable state, not an error (contracts.md).
type Outcome struct {
	ActionID  contracts.UUID
	State     actionledger.State
	AttemptID *contracts.UUID
	External  string
	Reason    string
}

func outcomeOf(r actionledger.Row) Outcome {
	o := Outcome{ActionID: r.ID, State: r.State, AttemptID: r.LatestAttemptID}
	if r.ExternalRef != nil {
		o.External = *r.ExternalRef
	}
	if r.ReasonCode != nil {
		o.Reason = *r.ReasonCode
	}
	return o
}

// revalidate re-checks current authority inside the claim transaction.
func (s *Service) revalidate(ctx context.Context, tx store.DBTX, r actionledger.Row) (string, error) {
	run, err := loadRun(ctx, tx, r.RunID)
	if err != nil {
		return "", err
	}
	res, err := capabilities.Resolve(ctx, tx, s.cfg.Catalog, r.OwnerID, run.bot, r.CapabilityID)
	if reason, denied := capabilities.IsDenied(err); denied {
		return reason, nil
	}
	if err != nil {
		return "", err
	}
	if res.Manifest.Version != r.ToolVersion || !res.Manifest.HasTarget(r.Destination) ||
		res.Manifest.Operation != r.Operation || string(res.Manifest.SideEffect) != r.SideEffect {
		return ReasonManifestChanged, nil
	}
	pol, err := activePolicy(ctx, tx, r.OwnerID)
	if err != nil {
		return "", err
	}
	if pol != r.PolicyRevision {
		return ReasonPolicyChanged, nil
	}
	a, err := actionledger.Decode(r.Canonical)
	if err != nil {
		return ReasonManifestChanged, nil
	}
	for _, d := range a.AttachmentDigests {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM artifacts WHERE owner_id = $1 AND blob_digest = $2
			AND state IN ('active', 'quarantine'))`, r.OwnerID.String(), d[:]).Scan(&ok); err != nil {
			return "", err
		}
		if !ok {
			return ReasonAttachmentUnknown, nil
		}
	}
	return "", nil
}

// VerifyLease re-reads the lease from the DB and checks it is bound to
// exactly this action/capability/version, unrevoked, unexpired and under
// the current fence. A lease of action A is unusable for action B.
func (s *Service) VerifyLease(ctx context.Context, leaseID contracts.UUID, r actionledger.Row) (LeaseBinding, error) {
	var action *string
	var capID string
	var version int64
	var fence contracts.Fence
	var exp time.Time
	var revoked *time.Time
	err := s.cfg.DB.QueryRow(ctx, `SELECT action_id, capability_id, version, restore_epoch, halt_generation, expires_at, revoked_at
		FROM capability_leases WHERE id = $1 AND owner_id = $2`, leaseID.String(), r.OwnerID.String()).
		Scan(&action, &capID, &version, &fence.RestoreEpoch, &fence.HaltGeneration, &exp, &revoked)
	if store.IsNoRows(err) {
		return LeaseBinding{}, ErrLease
	}
	if err != nil {
		return LeaseBinding{}, err
	}
	st, err := systemstate.ReadTx(ctx, s.cfg.DB)
	if err != nil {
		return LeaseBinding{}, ErrUnavailable
	}
	if action == nil || *action != r.ID.String() || capID != r.CapabilityID.String() || version != r.ToolVersion ||
		revoked != nil || !s.now().Before(exp) || fence.StaleAgainst(st.Fence()) || fence != r.Fence {
		return LeaseBinding{}, ErrLease
	}
	return LeaseBinding{LeaseID: leaseID, ActionID: r.ID, CapabilityID: r.CapabilityID,
		ProviderKey: actionledger.IdempotencyKey(r.ID), ExpiresAt: exp}, nil
}

// Dispatch performs the single authorized attempt of an action. Re-invoking
// Dispatch after a crash never re-sends: a claimed action is dispatching or
// unknown (reconciliation only) or already final (its outcome is returned).
func (s *Service) Dispatch(ctx context.Context, actionID contracts.UUID) (Outcome, error) {
	r, err := actionledger.GetTx(ctx, s.cfg.DB, actionID)
	if err != nil {
		return Outcome{}, err
	}
	switch r.State {
	case actionledger.StateAuthorized:
	case actionledger.StateConfirmed, actionledger.StateRejected, actionledger.StateUnknown,
		actionledger.StateManualReview, actionledger.StateDenied, actionledger.StateExpired, actionledger.StateCancelled:
		return outcomeOf(r), nil // read-only report; never a second send
	default:
		return outcomeOf(r), ErrConflict
	}
	a, err := actionledger.Decode(r.Canonical)
	if err != nil || a.ID != r.ID {
		return Outcome{}, ErrConflict
	}
	if err := s.fault(CheckpointPreClaim, actionID); err != nil {
		return Outcome{}, err
	}
	att, err := s.ledger.Claim(ctx, actionledger.ClaimRequest{ActionID: actionID, ExpectedDigest: r.Digest,
		AuthorizationRevision: r.AuthorizationRevision, Revalidate: s.revalidate})
	if err != nil {
		return Outcome{}, err
	}
	if err := s.fault(CheckpointPostClaim, actionID); err != nil {
		return Outcome{}, err
	}
	unknown := func(reason string) (Outcome, error) {
		if err := s.ledger.MarkUnknown(context.WithoutCancel(ctx), att, reason); err != nil {
			return Outcome{}, err
		}
		after, err := actionledger.GetTx(ctx, s.cfg.DB, actionID)
		if err != nil {
			return Outcome{}, err
		}
		return outcomeOf(after), nil
	}
	// Recheck the fence immediately before I/O (fail closed).
	st, err := systemstate.ReadTx(ctx, s.cfg.DB)
	if err != nil || st.Halted || st.Fence().StaleAgainst(att.Fence) || !st.MutationEnabled && capabilities.SideEffect(r.SideEffect).IsMutation() {
		return unknown("halted_before_send")
	}
	lease, err := s.VerifyLease(ctx, att.LeaseID, r)
	if err != nil {
		return unknown("lease_invalid_before_send")
	}
	cred, err := s.cfg.Credentials.ForLease(ctx, lease)
	if err != nil {
		return unknown("credential_unavailable")
	}
	if err := s.ledger.MarkSendStarted(ctx, att); err != nil {
		return Outcome{}, err
	}
	if err := s.fault(CheckpointPreSend, actionID); err != nil {
		return Outcome{}, err
	}
	res := s.cfg.Adapter.Execute(ctx, a, lease.ProviderKey, cred)
	if err := s.fault(CheckpointPostRemote, actionID); err != nil {
		return Outcome{}, err
	}
	wctx := context.WithoutCancel(ctx)
	ev := map[string]string{"status": safeCode(res.Status)}
	switch res.Kind {
	case ResultApplied:
		ev["receipt_id"] = safeCode(res.ReceiptID)
		err = s.ledger.Finish(wctx, att, actionledger.Outcome{State: actionledger.StateConfirmed, ExternalRef: ev["receipt_id"],
			Observation: actionledger.Observation{Kind: actionledger.ObsEffect, Source: actionledger.SourceProviderResponse,
				AdapterVersion: s.cfg.Adapter.Version(), Evidence: ev}})
	case ResultRejected:
		err = s.ledger.Finish(wctx, att, actionledger.Outcome{State: actionledger.StateRejected,
			Observation: actionledger.Observation{Kind: actionledger.ObsNoEffect, Source: actionledger.SourceProviderResponse,
				AdapterVersion: s.cfg.Adapter.Version(), Evidence: ev}})
	default:
		reason := res.Reason
		if reason == "" || !identLike(reason) {
			reason = "ambiguous_response"
		}
		return unknown(reason)
	}
	if err != nil {
		return Outcome{}, err
	}
	if err := s.fault(CheckpointAfterResultNoAck, actionID); err != nil {
		return Outcome{}, err
	}
	after, err := actionledger.GetTx(ctx, s.cfg.DB, actionID)
	if err != nil {
		return Outcome{}, err
	}
	return outcomeOf(after), nil
}

// Reconcile observes an unknown/manual_review action read-only.
func (s *Service) Reconcile(ctx context.Context, actionID contracts.UUID) (Outcome, error) {
	if _, err := s.rec.Reconcile(ctx, actionID); err != nil {
		return Outcome{}, err
	}
	r, err := actionledger.GetTx(ctx, s.cfg.DB, actionID)
	if err != nil {
		return Outcome{}, err
	}
	return outcomeOf(r), nil
}

// CapabilitySummary is what the model may see about a capability: IDs and
// locally reviewed metadata only, never leases or credentials.
type CapabilitySummary struct {
	CapabilityID contracts.UUID
	Version      int64
	Operation    string
	SideEffect   string
	Targets      []contracts.Target
}

// Discover lists the capabilities usable by a run (bound to its bot,
// enabled, reviewed, drift-free), filtered by the current fence.
func (s *Service) Discover(ctx context.Context, runID contracts.UUID) ([]CapabilitySummary, error) {
	run, err := loadRun(ctx, s.cfg.DB, runID)
	if err != nil {
		return nil, err
	}
	st, err := systemstate.ReadTx(ctx, s.cfg.DB)
	if err != nil || st.Halted || run.fence.StaleAgainst(st.Fence()) {
		return nil, actionledger.ErrHalted
	}
	rows, err := s.cfg.DB.Query(ctx, `SELECT capability_id FROM bot_capabilities WHERE owner_id = $1 AND bot_id = $2
		ORDER BY capability_id`, run.owner.String(), run.bot.String())
	if err != nil {
		return nil, err
	}
	var caps []contracts.UUID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		if u, err := contracts.ParseUUID(id); err == nil {
			caps = append(caps, u)
		}
	}
	rows.Close()
	var out []CapabilitySummary
	for _, c := range caps {
		res, err := capabilities.Resolve(ctx, s.cfg.DB, s.cfg.Catalog, run.owner, run.bot, c)
		if _, denied := capabilities.IsDenied(err); denied {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, CapabilitySummary{CapabilityID: c, Version: res.Manifest.Version, Operation: res.Manifest.Operation,
			SideEffect: string(res.Manifest.SideEffect), Targets: res.Manifest.Targets})
	}
	return out, nil
}

func identLike(s string) bool {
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

func safeCode(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "none"
	}
	return string(b)
}

// ActionPort adapts the broker to the PA-02 runtime ActionPort
// (internal/runtime.ActionPort): the workflow's PersistProposals and
// approval wakeups read real ledger state. In production this crosses the
// broker RPC boundary (mTLS / Unix socket, later slice); in G0 it is wired
// in-process with the broker's own pa_broker pool.
type ActionPort struct {
	Broker    *Service
	Proposals ProposalSource
}

// PersistProposals implements runtime.ActionPort.
func (p ActionPort) PersistProposals(ctx context.Context, key contracts.StepKey, responseRef contracts.UUID) ([]contracts.UUID, error) {
	if p.Broker == nil || p.Proposals == nil {
		return nil, ErrMisconfigured
	}
	raw, err := p.Proposals.Proposals(ctx, key, responseRef)
	if err != nil {
		return nil, err
	}
	return p.Broker.ProposeStep(ctx, key, responseRef, raw)
}

// Decision implements runtime.ActionPort.
func (p ActionPort) Decision(ctx context.Context, actionID contracts.UUID) (contracts.Decision, error) {
	if p.Broker == nil {
		return contracts.Decision{}, ErrMisconfigured
	}
	return p.Broker.Decision(ctx, actionID)
}
