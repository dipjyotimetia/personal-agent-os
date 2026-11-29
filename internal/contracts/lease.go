package contracts

import (
	"errors"
	"time"
)

// ErrInvalidLease is returned for a malformed capability lease.
var ErrInvalidLease = errors.New("contracts: invalid capability lease")

// CapabilityLease is a server-issued, owner-scoped, fenced and expiring
// grant of one capability to one run (contracts.md; PA-05/PA-08 own
// issuance and persistence). A lease presented by a caller is never proof:
// dispatch re-reads it from the DB and checks revocation, expiry and fence.
type CapabilityLease struct {
	ID           UUID       `json:"id"`
	OwnerID      UUID       `json:"owner_id"`
	RunID        UUID       `json:"run_id"`
	CapabilityID UUID       `json:"capability_id"`
	ActionID     *UUID      `json:"action_id,omitempty"`
	AccountID    *UUID      `json:"account_id,omitempty"`
	Version      int64      `json:"version"`
	Scope        Scope      `json:"scope"`
	Fence        Fence      `json:"fence"`
	IssuedAt     time.Time  `json:"issued_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
}

// Validate checks structural consistency: non-zero IDs, Version >= 1, a
// non-empty scope of the same owner that includes the capability and the
// same account, a valid fence, IssuedAt < ExpiresAt <= Scope.Deadline.
func (l CapabilityLease) Validate() error {
	if l.ID.Validate() != nil || l.OwnerID.Validate() != nil || l.RunID.Validate() != nil ||
		l.CapabilityID.Validate() != nil || l.Version < 1 {
		return ErrInvalidLease
	}
	if l.ActionID != nil && l.ActionID.Validate() != nil {
		return ErrInvalidLease
	}
	if l.AccountID != nil && l.AccountID.Validate() != nil {
		return ErrInvalidLease
	}
	if l.Scope.IsEmpty() || l.Scope.OwnerID != l.OwnerID || !l.Scope.HasCapability(l.CapabilityID) {
		return ErrInvalidLease
	}
	if (l.AccountID == nil) != (l.Scope.AccountID == nil) ||
		(l.AccountID != nil && *l.AccountID != *l.Scope.AccountID) {
		return ErrInvalidLease
	}
	if l.Fence.Validate() != nil || l.IssuedAt.IsZero() || !l.IssuedAt.Before(l.ExpiresAt) ||
		l.ExpiresAt.After(l.Scope.Deadline) {
		return ErrInvalidLease
	}
	return nil
}

// ActiveAt reports whether the lease is valid, unrevoked, unexpired at now
// and its fence matches current.
func (l CapabilityLease) ActiveAt(now time.Time, current Fence) bool {
	return l.Validate() == nil && l.RevokedAt == nil && !now.Before(l.IssuedAt) &&
		now.Before(l.ExpiresAt) && !l.Fence.StaleAgainst(current)
}
