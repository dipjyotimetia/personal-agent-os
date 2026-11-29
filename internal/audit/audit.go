// Package audit is the minimal PA-18 AuditAppender needed by W0-03: an
// append-only per-owner hash chain written inside the caller's business
// transaction (contracts.md "AuditAppender.AppendTx ... joins the supplied
// application transaction"). W0-05c owns off-host anchoring, telemetry and
// the full tamper/concurrency acceptance (PA-18-A06); this package provides
// the append path and an offline chain verifier used by tests.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
	"github.com/dipjyotimetia/personal-agent-os/internal/store"
)

// Actor roles (audit_log.actor_role CHECK).
const (
	RoleAPI    = "api"
	RoleBroker = "broker"
)

// MaxDetails bounds the number of safe detail entries.
const MaxDetails = 16

// ErrInvalidEvent is returned for a malformed SafeEvent.
var ErrInvalidEvent = errors.New("audit: invalid event")

// SafeEvent is safe metadata only: IDs, codes and short identifier-valued
// details. No payload, prompt, argument value or credential may appear
// (PA-18 "no raw prompts/credentials").
type SafeEvent struct {
	OwnerID        contracts.UUID
	ActorID        *contracts.UUID
	ActorRole      string
	Action         string // pa_ident, e.g. "action.claimed"
	TargetType     string // pa_ident, e.g. "action"
	TargetID       contracts.UUID
	ReasonCode     string
	CorrelationID  contracts.UUID
	PolicyRevision *int64
	Details        map[string]string // keys and values are pa_ident-like codes
}

func ident(s string) bool {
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

// Validate enforces the safe-metadata shape.
func (e SafeEvent) Validate() error {
	if e.OwnerID.Validate() != nil || e.TargetID.Validate() != nil || e.CorrelationID.Validate() != nil ||
		(e.ActorRole != RoleAPI && e.ActorRole != RoleBroker) || !ident(e.Action) || !ident(e.TargetType) ||
		!ident(e.ReasonCode) || len(e.Details) > MaxDetails {
		return ErrInvalidEvent
	}
	if e.ActorID != nil && e.ActorID.Validate() != nil {
		return ErrInvalidEvent
	}
	if e.PolicyRevision != nil && *e.PolicyRevision < 1 {
		return ErrInvalidEvent
	}
	for k, v := range e.Details {
		if !ident(k) || !ident(v) {
			return ErrInvalidEvent
		}
	}
	return nil
}

// Row is a stored audit row (verification input).
type Row struct {
	SafeEvent
	Seq      int64
	PrevHash *contracts.Digest
	RowHash  contracts.Digest
	At       time.Time
}

// Hash computes the canonical row hash.
func Hash(e SafeEvent, seq int64, prev *contracts.Digest, at time.Time) (contracts.Digest, error) {
	doc := map[string]any{
		"v":               int64(canonical.Version),
		"owner_id":        e.OwnerID.String(),
		"seq":             seq,
		"actor_role":      e.ActorRole,
		"action":          e.Action,
		"target_type":     e.TargetType,
		"target_id":       e.TargetID.String(),
		"reason_code":     e.ReasonCode,
		"correlation_id":  e.CorrelationID.String(),
		"at":              at.UTC().Format("2006-01-02T15:04:05.000000Z"),
		"actor_id":        nil,
		"policy_revision": nil,
		"prev_hash":       nil,
	}
	if e.ActorID != nil {
		doc["actor_id"] = e.ActorID.String()
	}
	if e.PolicyRevision != nil {
		doc["policy_revision"] = *e.PolicyRevision
	}
	if prev != nil {
		doc["prev_hash"] = prev.String()
	}
	details := map[string]string{}
	for k, v := range e.Details {
		details[k] = v
	}
	doc["details"] = details
	b, err := canonical.Marshal(doc)
	if err != nil {
		return contracts.Digest{}, ErrInvalidEvent
	}
	return contracts.Digest(sha256.Sum256(append([]byte("pa.audit.v1\x00"), b...))), nil
}

// lockKey derives the per-owner advisory lock key that serializes appends
// (including the very first append, before a head row exists).
func lockKey(owner contracts.UUID) int64 {
	h := sha256.Sum256(append([]byte("pa.audit.head\x00"), owner[:]...))
	return int64(binary.BigEndian.Uint64(h[:8]))
}

// AppendTx appends e to the owner's chain inside tx (the caller's business
// transaction; it never commits). It serializes on the owner's audit head
// (advisory transaction lock + head row lock), which is the "audit head"
// step of the contracts.md lock order: callers append after locking the
// fence, action and approval rows. Returns the assigned sequence number.
func AppendTx(ctx context.Context, tx store.DBTX, e SafeEvent) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey(e.OwnerID)); err != nil {
		return 0, err
	}
	var seq int64
	var prevB []byte
	err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_head WHERE owner_id = $1 FOR UPDATE`, e.OwnerID.String()).Scan(&seq, &prevB)
	first := store.IsNoRows(err)
	if err != nil && !first {
		return 0, err
	}
	var prev *contracts.Digest
	if !first {
		if len(prevB) != 32 {
			return 0, ErrInvalidEvent
		}
		d := contracts.Digest(prevB)
		prev = &d
	}
	next := seq + 1
	at := time.Now().UTC().Truncate(time.Microsecond)
	h, err := Hash(e, next, prev, at)
	if err != nil {
		return 0, err
	}
	details, err := json.Marshal(e.Details)
	if err != nil || e.Details == nil {
		details = []byte(`{}`)
	}
	var actor, prevArg any
	if e.ActorID != nil {
		actor = e.ActorID.String()
	}
	if prev != nil {
		prevArg = prev[:]
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_log (owner_id, seq, actor_id, actor_role, action, target_type, target_id,
			reason_code, correlation_id, policy_revision, safe_details, prev_hash, row_hash, encoding_version, at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, $14)`,
		e.OwnerID.String(), next, actor, e.ActorRole, e.Action, e.TargetType, e.TargetID.String(), e.ReasonCode,
		e.CorrelationID.String(), e.PolicyRevision, details, prevArg, h[:], at); err != nil {
		return 0, err
	}
	if first {
		_, err = tx.Exec(ctx, `INSERT INTO audit_head (owner_id, seq, hash) VALUES ($1, $2, $3)`, e.OwnerID.String(), next, h[:])
	} else {
		_, err = tx.Exec(ctx, `UPDATE audit_head SET seq = $2, hash = $3, updated_at = now() WHERE owner_id = $1`,
			e.OwnerID.String(), next, h[:])
	}
	if err != nil {
		return 0, err
	}
	return next, nil
}

// ErrChainBroken is returned by Verify for any break or tamper.
var ErrChainBroken = errors.New("audit: chain verification failed")

// Verify recomputes the chain of rows (ordered by seq). It reports the first
// broken sequence number.
func Verify(rows []Row) (int64, error) {
	var prev *contracts.Digest
	for i, r := range rows {
		if r.Seq != int64(i+1) {
			return r.Seq, ErrChainBroken
		}
		if (prev == nil) != (r.PrevHash == nil) || (prev != nil && *prev != *r.PrevHash) {
			return r.Seq, ErrChainBroken
		}
		h, err := Hash(r.SafeEvent, r.Seq, r.PrevHash, r.At)
		if err != nil || h != r.RowHash {
			return r.Seq, ErrChainBroken
		}
		d := r.RowHash
		prev = &d
	}
	return 0, nil
}

// LoadRows reads an owner's chain for verification (pa_backup or admin).
func LoadRows(ctx context.Context, db store.DBTX, owner contracts.UUID) ([]Row, error) {
	rows, err := db.Query(ctx, `SELECT seq, actor_id, actor_role, action, target_type, target_id, reason_code,
			correlation_id, policy_revision, safe_details, prev_hash, row_hash, at
		FROM audit_log WHERE owner_id = $1 ORDER BY seq`, owner.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var actor *string
		var target, corr string
		var details []byte
		var prevB, hashB []byte
		if err := rows.Scan(&r.Seq, &actor, &r.ActorRole, &r.Action, &r.TargetType, &target, &r.ReasonCode, &corr,
			&r.PolicyRevision, &details, &prevB, &hashB, &r.At); err != nil {
			return nil, err
		}
		r.OwnerID = owner
		if actor != nil {
			a, err := contracts.ParseUUID(*actor)
			if err != nil {
				return nil, ErrChainBroken
			}
			r.ActorID = &a
		}
		var perr error
		if r.TargetID, perr = contracts.ParseUUID(target); perr != nil {
			return nil, ErrChainBroken
		}
		if r.CorrelationID, perr = contracts.ParseUUID(corr); perr != nil {
			return nil, ErrChainBroken
		}
		if err := json.Unmarshal(details, &r.Details); err != nil {
			return nil, ErrChainBroken
		}
		if len(r.Details) == 0 {
			r.Details = nil
		}
		if prevB != nil {
			if len(prevB) != 32 {
				return nil, ErrChainBroken
			}
			d := contracts.Digest(prevB)
			r.PrevHash = &d
		}
		if len(hashB) != 32 {
			return nil, ErrChainBroken
		}
		r.RowHash = contracts.Digest(hashB)
		out = append(out, r)
	}
	return out, rows.Err()
}
