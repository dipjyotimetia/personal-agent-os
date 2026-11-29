// Package approvals is the PA-07 exact-approval lifecycle for W0-03c:
// approval requests bound to one action digest and authorization revision,
// purpose-bound single-use challenges (random 32 bytes, only the hash is
// stored) bound to origin, RP ID, session, principal, approval, revision,
// digest and expiry, CAS owner decisions with an ID-only outbox wakeup, the
// exact internal consume port used by the PA-06 claim transaction, and
// expiry / halt-restore revocation sweeps.
//
// WebAuthn here is a structural, synthetic subset: client data JSON and
// authenticator data are checked by this package (type, challenge, origin,
// RP ID hash, UP and UV flags, sign counter, registered unrevoked
// credential), while the signature check is delegated to a
// SignatureVerifier port. G0 provides only the synthetic test verifier in
// approvalstest; production wiring has none and fails closed. Real passkeys
// with a vetted WebAuthn library are G1 (PA-16/PA-07).
package approvals

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/actionledger"
	"github.com/dipjyotimetia/personal-agent-os/internal/audit"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/outbox"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
	"github.com/dipjyotimetia/personal-agent-os/internal/systemstate"
)

// Defaults (contracts.md proposed defaults).
const (
	ChallengeTTL           = 5 * time.Minute
	BackgroundApprovalTTL  = 30 * time.Minute
	InteractiveApprovalTTL = 24 * time.Hour
)

// Safe errors.
var (
	ErrNoApproval      = contracts.NewError(contracts.CodeForbidden, "no exact approval")
	ErrNotPending      = contracts.NewError(contracts.CodeConflict, "approval not pending")
	ErrReplay          = contracts.NewError(contracts.CodeConflict, "challenge already used")
	ErrChallenge       = contracts.NewError(contracts.CodeForbidden, "challenge binding mismatch")
	ErrOrigin          = contracts.NewError(contracts.CodeForbidden, "origin mismatch")
	ErrRPID            = contracts.NewError(contracts.CodeForbidden, "relying party mismatch")
	ErrSession         = contracts.NewError(contracts.CodeForbidden, "session mismatch")
	ErrUV              = contracts.NewError(contracts.CodeForbidden, "user verification required")
	ErrCredential      = contracts.NewError(contracts.CodeForbidden, "credential not registered")
	ErrSignature       = contracts.NewError(contracts.CodeForbidden, "assertion signature invalid")
	ErrCounter         = contracts.NewError(contracts.CodeForbidden, "authenticator counter anomaly")
	ErrExpired         = contracts.NewError(contracts.CodeExpired, "approval or challenge expired")
	ErrStaleFence      = contracts.NewError(contracts.CodeForbidden, "approval fence stale")
	ErrHalted          = contracts.NewError(contracts.CodeHalted, "system halted")
	ErrUnavailable     = contracts.NewError(contracts.CodeUnavailable, "approval state unavailable")
	ErrUnauthenticated = contracts.NewError(contracts.CodeUnauthenticated, "owner authentication required")
	ErrInvalid         = contracts.NewError(contracts.CodeInvalid, "invalid approval request")
)

// ApprovalReceipt is evidence of a decision, not a bearer permission
// (PA-07): it is never accepted as authority by any port.
type ApprovalReceipt struct {
	ApprovalID            contracts.UUID   `json:"approval_id"`
	ActionID              contracts.UUID   `json:"action_id"`
	AuthorizationRevision int64            `json:"authorization_revision"`
	Digest                contracts.Digest `json:"digest"`
}

// ApprovalRequest is the broker's request for an exact approval.
type ApprovalRequest struct {
	ActionID       contracts.UUID
	Digest         contracts.Digest
	PolicyRevision int64
	Severity       string // standard | high_risk
	Purpose        string
	ExpiresAt      time.Time
}

// RequestTx inserts the pending approval for the locked action r inside the
// broker's proposal transaction (r must be in proposed state and lock-held).
func RequestTx(ctx context.Context, tx store.DBTX, r actionledger.Row, req ApprovalRequest) (contracts.UUID, error) {
	if !validRequest(r, req) {
		return contracts.UUID{}, ErrInvalid
	}
	id := contracts.NewV7()
	_, err := tx.Exec(ctx, `INSERT INTO approvals (id, owner_id, action_id, authorization_revision, authorized_attempt_no,
			action_digest, policy_revision, restore_epoch, halt_generation, purpose, severity, state, expires_at, revision)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', $12, 1)`,
		id.String(), r.OwnerID.String(), r.ID.String(), r.AuthorizationRevision, r.AttemptCount+1, r.Digest[:],
		r.PolicyRevision, r.Fence.RestoreEpoch, r.Fence.HaltGeneration, req.Purpose, req.Severity,
		req.ExpiresAt.UTC().Truncate(time.Microsecond))
	return id, err
}

type approvalRow struct {
	id, actionID      contracts.UUID
	ownerID           contracts.UUID
	authRev, revision int64
	attemptNo         int
	digest            contracts.Digest
	fence             contracts.Fence
	state             string
	expiresAt         time.Time
}

func scanApproval(sc interface{ Scan(...any) error }) (approvalRow, error) {
	var a approvalRow
	var id, act, owner string
	var d []byte
	err := sc.Scan(&id, &act, &owner, &a.authRev, &a.revision, &a.attemptNo, &d, &a.fence.RestoreEpoch,
		&a.fence.HaltGeneration, &a.state, &a.expiresAt)
	if store.IsNoRows(err) {
		return approvalRow{}, ErrNoApproval
	}
	if err != nil {
		return approvalRow{}, err
	}
	var e1, e2, e3 error
	a.id, e1 = contracts.ParseUUID(id)
	a.actionID, e2 = contracts.ParseUUID(act)
	a.ownerID, e3 = contracts.ParseUUID(owner)
	if e1 != nil || e2 != nil || e3 != nil || len(d) != 32 {
		return approvalRow{}, ErrUnavailable
	}
	a.digest = contracts.Digest(d)
	return a, nil
}

const approvalCols = `id, action_id, owner_id, authorization_revision, revision, authorized_attempt_no, action_digest,
	restore_epoch, halt_generation, state, expires_at`

// Consumer implements actionledger.ApprovalConsumer (the exact internal
// privileged consume port). It runs inside the broker's claim transaction.
type Consumer struct {
	Now func() time.Time
}

var _ actionledger.ApprovalConsumer = Consumer{}

func (c Consumer) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// ConsumeTx locks the approval of (actionID, authRevision) and consumes it
// iff it is allowed, unexpired and bound to exactly digest and fence. Any
// mismatch fails with no side effect (the caller's transaction rolls back).
func (c Consumer) ConsumeTx(ctx context.Context, tx store.DBTX, actionID contracts.UUID, authRevision int64,
	digest contracts.Digest, fence contracts.Fence) (contracts.UUID, error) {
	a, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE action_id = $1 AND authorization_revision = $2 FOR UPDATE`, actionID.String(), authRevision))
	if err != nil {
		return contracts.UUID{}, err
	}
	switch {
	case a.state == "consumed":
		return contracts.UUID{}, ErrReplay
	case a.state != "allowed":
		return contracts.UUID{}, ErrNoApproval
	case a.digest != digest:
		return contracts.UUID{}, ErrNoApproval
	case a.fence.StaleAgainst(fence):
		return contracts.UUID{}, ErrStaleFence
	case !c.now().Before(a.expiresAt):
		return contracts.UUID{}, ErrExpired
	}
	tag, err := tx.Exec(ctx, `UPDATE approvals SET state = 'consumed', consumed_at = now(), revision = revision + 1
		WHERE id = $1 AND revision = $2 AND state = 'allowed'`, a.id.String(), a.revision)
	if err != nil {
		return contracts.UUID{}, err
	}
	if tag.RowsAffected() != 1 {
		return contracts.UUID{}, ErrReplay
	}
	return a.id, nil
}

// RevokeForActionTx revokes every live approval of an invalidated action.
func (Consumer) RevokeForActionTx(ctx context.Context, tx store.DBTX, actionID contracts.UUID, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE approvals SET state = 'revoked', reason_code = $2, revision = revision + 1
		WHERE action_id = $1 AND state IN ('pending', 'allowed')`, actionID.String(), reason)
	return err
}

// SignatureVerifier verifies an assertion signature over signedData with
// the registered credential public key. G0 has only a synthetic test
// implementation (approvalstest); no production verifier exists yet.
type SignatureVerifier interface {
	Verify(publicKey, signedData, signature []byte) error
}

// Config configures the API-side service.
type Config struct {
	API      store.Pool // pa_api
	RPID     string     // expected relying party ID (server configuration)
	Origin   string     // expected exact origin (server configuration)
	Verifier SignatureVerifier
	Now      func() time.Time
}

// Service is the owner-facing approval service (pa_api).
type Service struct{ cfg Config }

// ErrMisconfigured is returned by New for missing dependencies.
var ErrMisconfigured = errors.New("approvals: missing dependency")

// New validates cfg. A missing verifier fails closed.
func New(cfg Config) (*Service, error) {
	if cfg.API == nil || cfg.Verifier == nil || cfg.RPID == "" || cfg.Origin == "" {
		return nil, ErrMisconfigured
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// ChallengeOptions is what the client needs to produce an assertion.
type ChallengeOptions struct {
	ChallengeID           contracts.UUID
	Challenge             []byte
	RPID                  string
	ApprovalID            contracts.UUID
	ActionDigest          contracts.Digest
	AuthorizationRevision int64
	ExpiresAt             time.Time
	UserVerification      string // always "required"
}

func requireOwner(auth contracts.AuthContext) error {
	if auth.Validate() != nil || auth.Principal.Role != contracts.RoleOwner {
		return ErrUnauthenticated
	}
	return nil
}

func (s *Service) checkSession(ctx context.Context, tx store.DBTX, auth contracts.AuthContext) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT revoked_at IS NULL AND expires_at > now() FROM auth_sessions
		WHERE owner_id = $1 AND id = $2 AND user_id = $3`, auth.Principal.OwnerID.String(), auth.SessionID.String(),
		auth.Principal.SubjectID.String()).Scan(&ok)
	if store.IsNoRows(err) || (err == nil && !ok) {
		return ErrSession
	}
	return err
}

func (s *Service) newChallenge(ctx context.Context, tx store.DBTX, auth contracts.AuthContext, purpose string,
	approval *approvalRow) (ChallengeOptions, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ChallengeOptions{}, ErrUnavailable
	}
	h := sha256.Sum256(raw)
	now := s.now()
	exp := now.Add(ChallengeTTL).Truncate(time.Microsecond)
	opts := ChallengeOptions{ChallengeID: contracts.NewV7(), Challenge: raw, RPID: s.cfg.RPID, UserVerification: "required"}
	var appr, rev, dig any
	if approval != nil {
		if approval.expiresAt.Before(exp) {
			exp = approval.expiresAt
		}
		if !exp.After(now) {
			return ChallengeOptions{}, ErrExpired
		}
		appr, rev, dig = approval.id.String(), approval.authRev, approval.digest[:]
		opts.ApprovalID, opts.ActionDigest, opts.AuthorizationRevision = approval.id, approval.digest, approval.authRev
	}
	opts.ExpiresAt = exp
	_, err := tx.Exec(ctx, `INSERT INTO webauthn_challenges (id, owner_id, challenge_hash, approval_id,
			authorization_revision, action_digest, session_id, principal_id, rp_id, origin, purpose, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		opts.ChallengeID.String(), auth.Principal.OwnerID.String(), h[:], appr, rev, dig, auth.SessionID.String(),
		auth.Principal.SubjectID.String(), s.cfg.RPID, s.cfg.Origin, purpose, exp, now.Truncate(time.Microsecond))
	if err != nil {
		return ChallengeOptions{}, err
	}
	return opts, nil
}

// BeginAssertion creates a single-use approve challenge bound to the
// pending approval, its authorization revision and digest, the verified
// session and principal, the configured RP ID and origin, expiring at
// min(now+5m, approval expiry).
func (s *Service) BeginAssertion(ctx context.Context, approvalID contracts.UUID, auth contracts.AuthContext) (ChallengeOptions, error) {
	if err := requireOwner(auth); err != nil {
		return ChallengeOptions{}, err
	}
	var opts ChallengeOptions
	err := store.InTx(ctx, s.cfg.API, func(tx store.DBTX) error {
		if err := s.checkSession(ctx, tx, auth); err != nil {
			return err
		}
		a, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = $1 AND owner_id = $2`,
			approvalID.String(), auth.Principal.OwnerID.String()))
		if err != nil {
			return err
		}
		if a.state != "pending" {
			return ErrNotPending
		}
		if !s.now().Before(a.expiresAt) {
			return ErrExpired
		}
		opts, err = s.newChallenge(ctx, tx, auth, "approve", &a)
		return err
	})
	return opts, err
}

// BeginLogin creates a login-purpose challenge (PA-16 login flow stand-in,
// used to prove a login challenge can never approve an action).
func (s *Service) BeginLogin(ctx context.Context, auth contracts.AuthContext) (ChallengeOptions, error) {
	if err := requireOwner(auth); err != nil {
		return ChallengeOptions{}, err
	}
	var opts ChallengeOptions
	err := store.InTx(ctx, s.cfg.API, func(tx store.DBTX) error {
		var err error
		opts, err = s.newChallenge(ctx, tx, auth, "login", nil)
		return err
	})
	return opts, err
}

// Assertion is a WebAuthn-shaped assertion.
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// Decision is an owner decision on one approval. Allow requires an
// assertion; Deny only needs the verified session (it reduces authority).
type Decision struct {
	ApprovalID contracts.UUID
	Allow      bool
	Assertion  *Assertion
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// WebAuthn authenticator data flags.
const (
	FlagUP = 0x01
	FlagUV = 0x04
)

// Decide records an owner decision with lock order fence -> action ->
// approval -> challenge -> passkey -> audit head -> outbox, CAS on every
// row, and an ID-only approval wakeup event. Any verification failure
// rolls back with no state change; a used challenge is a replay.
func (s *Service) Decide(ctx context.Context, auth contracts.AuthContext, d Decision) (ApprovalReceipt, error) {
	if err := requireOwner(auth); err != nil {
		return ApprovalReceipt{}, err
	}
	if d.ApprovalID.Validate() != nil || (d.Allow && d.Assertion == nil) {
		return ApprovalReceipt{}, ErrInvalid
	}
	owner := auth.Principal.OwnerID
	var receipt ApprovalReceipt
	err := store.InTx(ctx, s.cfg.API, func(tx store.DBTX) error {
		// 1. Fence.
		st, err := systemstate.LockShareTx(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := s.checkSession(ctx, tx, auth); err != nil {
			return err
		}
		var actionS string
		err = tx.QueryRow(ctx, `SELECT action_id FROM approvals WHERE id = $1 AND owner_id = $2`,
			d.ApprovalID.String(), owner.String()).Scan(&actionS)
		if store.IsNoRows(err) {
			return ErrNoApproval
		}
		if err != nil {
			return err
		}
		actionID, err := contracts.ParseUUID(actionS)
		if err != nil {
			return ErrUnavailable
		}
		// 2. Action.
		r, err := actionledger.LockTx(ctx, tx, actionID)
		if err != nil {
			return err
		}
		if r.State != actionledger.StateAwaitingApproval {
			return ErrNotPending
		}
		// 3. Approval.
		a, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = $1 FOR UPDATE`, d.ApprovalID.String()))
		if err != nil {
			return err
		}
		if a.state != "pending" {
			return ErrNotPending
		}
		if a.authRev != r.AuthorizationRevision || a.digest != r.Digest {
			return ErrNoApproval
		}
		if !s.now().Before(a.expiresAt) {
			return ErrExpired
		}
		actor := auth.Principal.SubjectID
		meta := actionledger.EventMeta{ActorRole: audit.RoleAPI, ActorID: &actor, Fence: st.Fence()}
		if !d.Allow {
			tag, err := tx.Exec(ctx, `UPDATE approvals SET state = 'denied', decided_at = now(), decided_by = $3,
					decision_method = 'owner_session_deny', session_id = $4, revision = revision + 1
				WHERE id = $1 AND revision = $2 AND state = 'pending'`, a.id.String(), a.revision, actor.String(), auth.SessionID.String())
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrNotPending
			}
			if _, err := actionledger.TransitionTx(ctx, tx, r, actionledger.StateDenied, "owner_denied", meta); err != nil {
				return err
			}
		} else {
			if st.Halted {
				return ErrHalted
			}
			if a.fence.StaleAgainst(st.Fence()) {
				return ErrStaleFence
			}
			challengeID, assertionDigest, err := s.verifyAssertion(ctx, tx, auth, a, d.Assertion)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE approvals SET state = 'allowed', decided_at = now(), decided_by = $3,
					decision_method = 'webauthn_uv', session_id = $4, assertion_digest = $5, challenge_id = $6,
					revision = revision + 1
				WHERE id = $1 AND revision = $2 AND state = 'pending'`, a.id.String(), a.revision, actor.String(),
				auth.SessionID.String(), assertionDigest[:], challengeID.String())
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrNotPending
			}
			if _, err := actionledger.TransitionTx(ctx, tx, r, actionledger.StateAuthorized, "owner_approved", meta); err != nil {
				return err
			}
		}
		if err := wakeupTx(ctx, tx, r, st.Fence()); err != nil {
			return err
		}
		receipt = ApprovalReceipt{ApprovalID: a.id, ActionID: r.ID, AuthorizationRevision: a.authRev, Digest: a.digest}
		return nil
	})
	if err != nil {
		return ApprovalReceipt{}, err
	}
	return receipt, nil
}

func (s *Service) verifyAssertion(ctx context.Context, tx store.DBTX, auth contracts.AuthContext, a approvalRow,
	as *Assertion) (contracts.UUID, contracts.Digest, error) {
	var cd clientData
	if err := contracts.DecodeStrict(bytes.NewReader(as.ClientDataJSON), &cd); err != nil || cd.Type != "webauthn.get" || cd.CrossOrigin {
		return contracts.UUID{}, contracts.Digest{}, ErrChallenge
	}
	raw, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(raw) != 32 {
		return contracts.UUID{}, contracts.Digest{}, ErrChallenge
	}
	h := sha256.Sum256(raw)
	// 4. Challenge (lock).
	var (
		cid, purpose, session, principal, rpID, origin string
		appr                                           *string
		rev                                            *int64
		dig                                            []byte
		exp                                            time.Time
		used                                           *time.Time
	)
	err = tx.QueryRow(ctx, `SELECT id, purpose, approval_id, authorization_revision, action_digest, session_id,
			principal_id, rp_id, origin, expires_at, used_at
		FROM webauthn_challenges WHERE challenge_hash = $1 AND owner_id = $2 FOR UPDATE`, h[:], auth.Principal.OwnerID.String()).
		Scan(&cid, &purpose, &appr, &rev, &dig, &session, &principal, &rpID, &origin, &exp, &used)
	if store.IsNoRows(err) {
		return contracts.UUID{}, contracts.Digest{}, ErrChallenge
	}
	if err != nil {
		return contracts.UUID{}, contracts.Digest{}, err
	}
	switch {
	case used != nil:
		return contracts.UUID{}, contracts.Digest{}, ErrReplay
	case purpose != "approve" || appr == nil || *appr != a.id.String() || rev == nil || *rev != a.authRev ||
		!bytes.Equal(dig, a.digest[:]):
		return contracts.UUID{}, contracts.Digest{}, ErrChallenge
	case session != auth.SessionID.String() || principal != auth.Principal.SubjectID.String():
		return contracts.UUID{}, contracts.Digest{}, ErrSession
	case !s.now().Before(exp):
		return contracts.UUID{}, contracts.Digest{}, ErrExpired
	case origin != s.cfg.Origin || cd.Origin != s.cfg.Origin:
		return contracts.UUID{}, contracts.Digest{}, ErrOrigin
	case rpID != s.cfg.RPID:
		return contracts.UUID{}, contracts.Digest{}, ErrRPID
	}
	ad := as.AuthenticatorData
	if len(ad) < 37 {
		return contracts.UUID{}, contracts.Digest{}, ErrRPID
	}
	rpHash := sha256.Sum256([]byte(s.cfg.RPID))
	if !bytes.Equal(ad[:32], rpHash[:]) {
		return contracts.UUID{}, contracts.Digest{}, ErrRPID
	}
	if ad[32]&FlagUP == 0 || ad[32]&FlagUV == 0 {
		return contracts.UUID{}, contracts.Digest{}, ErrUV
	}
	counter := int64(binary.BigEndian.Uint32(ad[33:37]))
	// 5. Passkey (lock for the counter).
	var pkID string
	var pub []byte
	var stored int64
	var revoked *time.Time
	err = tx.QueryRow(ctx, `SELECT id, public_key, sign_count, revoked_at FROM passkeys
		WHERE owner_id = $1 AND user_id = $2 AND credential_id = $3 FOR UPDATE`, auth.Principal.OwnerID.String(),
		auth.Principal.SubjectID.String(), as.CredentialID).Scan(&pkID, &pub, &stored, &revoked)
	if store.IsNoRows(err) || (err == nil && revoked != nil) {
		return contracts.UUID{}, contracts.Digest{}, ErrCredential
	}
	if err != nil {
		return contracts.UUID{}, contracts.Digest{}, err
	}
	cdh := sha256.Sum256(as.ClientDataJSON)
	signed := append(append([]byte{}, ad...), cdh[:]...)
	if s.cfg.Verifier.Verify(pub, signed, as.Signature) != nil {
		return contracts.UUID{}, contracts.Digest{}, ErrSignature
	}
	if (stored > 0 || counter > 0) && counter <= stored {
		return contracts.UUID{}, contracts.Digest{}, ErrCounter
	}
	if _, err := tx.Exec(ctx, `UPDATE passkeys SET sign_count = $2 WHERE id = $1`, pkID, counter); err != nil {
		return contracts.UUID{}, contracts.Digest{}, err
	}
	tag, err := tx.Exec(ctx, `UPDATE webauthn_challenges SET used_at = now() WHERE id = $1 AND used_at IS NULL`, cid)
	if err != nil {
		return contracts.UUID{}, contracts.Digest{}, err
	}
	if tag.RowsAffected() != 1 {
		return contracts.UUID{}, contracts.Digest{}, ErrReplay
	}
	challengeID, err := contracts.ParseUUID(cid)
	if err != nil {
		return contracts.UUID{}, contracts.Digest{}, ErrUnavailable
	}
	// Assertion metadata digest only (never the assertion itself).
	md := sha256.New()
	md.Write(ad)
	md.Write(cdh[:])
	md.Write(as.Signature)
	return challengeID, contracts.Digest(md.Sum(nil)), nil
}

// wakeupTx enqueues the ID-only approval wakeup for the run aggregate.
func wakeupTx(ctx context.Context, tx store.DBTX, r actionledger.Row, fence contracts.Fence) error {
	subject := r.ID
	return outbox.InsertTx(ctx, tx, outbox.EventApprovalWakeup, contracts.EventEnvelope{
		EventID: contracts.NewV7(), SchemaVersion: contracts.EnvelopeSchemaVersion, OwnerID: r.OwnerID,
		AggregateID: r.RunID, Revision: r.Revision + 1, CorrelationID: contracts.NewV7(),
		OccurredAt: time.Now().UTC().Truncate(time.Microsecond), SubjectID: &subject, Labels: r.Labels,
	}, fence)
}

// Sweeper runs the broker-side expiry and halt/restore revocation sweeps
// (pa_broker). Both follow the lock order fence -> action -> approval.
type Sweeper struct {
	DB  store.Pool // pa_broker
	Now func() time.Time
}

func (s Sweeper) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ExpireDue expires every live approval whose expiry passed, expires its
// awaiting/authorized action and wakes the run (PA-07-A05). Returns count.
func (s Sweeper) ExpireDue(ctx context.Context) (int, error) {
	return s.sweep(ctx, `SELECT action_id FROM approvals WHERE state IN ('pending', 'allowed') AND expires_at <= $1`,
		[]any{s.now()}, func(st contracts.SystemState, a approvalRow) (bool, actionledger.State, string) {
			return !s.now().Before(a.expiresAt), actionledger.StateExpired, "approval_expired"
		})
}

// RevokeStale revokes every live approval captured under a fence that is no
// longer current (halt generation or restore epoch moved) and cancels its
// action (PA-07-A06). Returns count.
func (s Sweeper) RevokeStale(ctx context.Context) (int, error) {
	st, err := systemstate.ReadTx(ctx, s.DB)
	if err != nil {
		return 0, ErrUnavailable
	}
	return s.sweep(ctx, `SELECT action_id FROM approvals WHERE state IN ('pending', 'allowed')
			AND (restore_epoch <> $1 OR halt_generation <> $2)`, []any{st.RestoreEpoch, st.HaltGeneration},
		func(cur contracts.SystemState, a approvalRow) (bool, actionledger.State, string) {
			return a.fence.StaleAgainst(cur.Fence()), actionledger.StateCancelled, "stale_fence"
		})
}

func (s Sweeper) sweep(ctx context.Context, q string, args []any,
	due func(contracts.SystemState, approvalRow) (bool, actionledger.State, string)) (int, error) {
	if s.DB == nil {
		return 0, ErrUnavailable
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	var ids []contracts.UUID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		if u, err := contracts.ParseUUID(id); err == nil {
			ids = append(ids, u)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, actionID := range ids {
		changed := false
		err := store.InTx(ctx, s.DB, func(tx store.DBTX) error {
			st, err := systemstate.LockShareTx(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			r, err := actionledger.LockTx(ctx, tx, actionID)
			if err != nil {
				return err
			}
			a, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals
				WHERE action_id = $1 AND state IN ('pending', 'allowed') FOR UPDATE`, actionID.String()))
			if errors.Is(err, ErrNoApproval) {
				return nil
			}
			if err != nil {
				return err
			}
			ok, to, reason := due(st, a)
			if !ok {
				return nil
			}
			newState := "revoked"
			if to == actionledger.StateExpired {
				newState = "expired"
			}
			if _, err := tx.Exec(ctx, `UPDATE approvals SET state = $3, reason_code = $4, revision = revision + 1
				WHERE id = $1 AND revision = $2`, a.id.String(), a.revision, newState, reason); err != nil {
				return err
			}
			if r.State == actionledger.StateAwaitingApproval || r.State == actionledger.StateAuthorized {
				if _, err := actionledger.TransitionTx(ctx, tx, r, to, reason,
					actionledger.EventMeta{ActorRole: audit.RoleBroker, Fence: st.Fence()}); err != nil {
					return err
				}
			}
			changed = true
			return wakeupTx(ctx, tx, r, st.Fence())
		})
		if err != nil {
			return n, err
		}
		if changed {
			n++
		}
	}
	return n, nil
}

// validRequest checks that req exactly matches the locked action row. Expiry
// is compared at the stored timestamptz precision (microseconds): the row's
// expires_at was truncated on insert, so a nanosecond-precision request
// expiry equal to it at microsecond precision is not "later". Any expiry
// later at microsecond precision is still rejected.
func validRequest(r actionledger.Row, req ApprovalRequest) bool {
	return req.ActionID == r.ID && req.Digest == r.Digest && req.PolicyRevision == r.PolicyRevision &&
		(req.Severity == "standard" || req.Severity == "high_risk") &&
		!req.ExpiresAt.UTC().Truncate(time.Microsecond).After(r.ExpiresAt.UTC().Truncate(time.Microsecond))
}
