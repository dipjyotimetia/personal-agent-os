package contracts

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// ErrInvalidScope is returned for a malformed scope.
var ErrInvalidScope = errors.New("contracts: invalid scope")

// Scope is a bounded grant of authority (contracts.md; INV-08). All set
// fields are allow-lists with deny-by-absence semantics:
//   - AccountID nil means no account access (not "any account").
//   - ResourceIDs empty means no resource access (not "all resources").
//   - CapabilityIDs empty means the scope is empty and denies everything.
//
// There are no wildcards. Scopes are only ever narrowed (Intersect); a
// scope from a model, tool, child result or persona is never authority.
type Scope struct {
	OwnerID       UUID      `json:"owner_id"`
	AccountID     *UUID     `json:"account_id,omitempty"`
	ResourceIDs   []string  `json:"resource_ids"`
	Purpose       string    `json:"purpose"`
	CapabilityIDs []UUID    `json:"capability_ids"`
	Deadline      time.Time `json:"deadline"`
}

// Validate rejects zero/invalid IDs, duplicate set members, an invalid
// purpose identifier, or a zero deadline. A valid scope may still be empty.
func (s Scope) Validate() error {
	if s.OwnerID.Validate() != nil || s.Deadline.IsZero() || !validOperation(s.Purpose) {
		return ErrInvalidScope
	}
	if s.AccountID != nil && s.AccountID.Validate() != nil {
		return ErrInvalidScope
	}
	seenR := make(map[string]struct{}, len(s.ResourceIDs))
	for _, r := range s.ResourceIDs {
		if r == "" || !validResourceID(r) {
			return ErrInvalidScope
		}
		if _, dup := seenR[r]; dup {
			return ErrInvalidScope
		}
		seenR[r] = struct{}{}
	}
	seenC := make(map[UUID]struct{}, len(s.CapabilityIDs))
	for _, c := range s.CapabilityIDs {
		if c.Validate() != nil {
			return ErrInvalidScope
		}
		if _, dup := seenC[c]; dup {
			return ErrInvalidScope
		}
		seenC[c] = struct{}{}
	}
	return nil
}

// IsEmpty reports whether s grants nothing: invalid, no capabilities, no
// purpose or no deadline. An empty scope denies (contracts.md).
func (s Scope) IsEmpty() bool {
	return s.Validate() != nil || len(s.CapabilityIDs) == 0
}

// ExpiredAt reports whether the scope deadline has passed at now.
func (s Scope) ExpiredAt(now time.Time) bool { return !now.Before(s.Deadline) }

// HasCapability reports exact membership.
func (s Scope) HasCapability(id UUID) bool {
	return !id.IsZero() && slices.Contains(s.CapabilityIDs, id)
}

// HasResource reports exact membership.
func (s Scope) HasResource(id string) bool { return id != "" && slices.Contains(s.ResourceIDs, id) }

// Intersect returns the narrowest scope permitted by both a and b (PA-15
// child scope = parent ∩ profile ∩ policy ∩ requested). Rules:
//   - Either input invalid, owners differ or purposes differ => empty Scope{}.
//   - AccountID kept only if both name the same account, otherwise nil.
//   - ResourceIDs and CapabilityIDs: set intersection, sorted.
//   - Deadline: the earlier deadline.
//
// Intersect is commutative and never widens either input. The result may be
// empty (IsEmpty), which denies.
func Intersect(a, b Scope) Scope {
	if a.Validate() != nil || b.Validate() != nil || a.OwnerID != b.OwnerID || a.Purpose != b.Purpose {
		return Scope{}
	}
	out := Scope{OwnerID: a.OwnerID, Purpose: a.Purpose, Deadline: a.Deadline}
	if b.Deadline.Before(a.Deadline) {
		out.Deadline = b.Deadline
	}
	if a.AccountID != nil && b.AccountID != nil && *a.AccountID == *b.AccountID {
		id := *a.AccountID
		out.AccountID = &id
	}
	for _, r := range a.ResourceIDs {
		if slices.Contains(b.ResourceIDs, r) {
			out.ResourceIDs = append(out.ResourceIDs, r)
		}
	}
	slices.SortFunc(out.ResourceIDs, strings.Compare)
	for _, c := range a.CapabilityIDs {
		if slices.Contains(b.CapabilityIDs, c) {
			out.CapabilityIDs = append(out.CapabilityIDs, c)
		}
	}
	slices.SortFunc(out.CapabilityIDs, UUID.Compare)
	return out
}

// Within reports whether s grants nothing outside outer (s ⊆ outer).
func (s Scope) Within(outer Scope) bool {
	if s.Validate() != nil || outer.Validate() != nil || s.OwnerID != outer.OwnerID ||
		s.Purpose != outer.Purpose || s.Deadline.After(outer.Deadline) {
		return false
	}
	if s.AccountID != nil && (outer.AccountID == nil || *s.AccountID != *outer.AccountID) {
		return false
	}
	for _, r := range s.ResourceIDs {
		if !slices.Contains(outer.ResourceIDs, r) {
			return false
		}
	}
	for _, c := range s.CapabilityIDs {
		if !slices.Contains(outer.CapabilityIDs, c) {
			return false
		}
	}
	return true
}
