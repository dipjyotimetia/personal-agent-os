package contracts

import "errors"

// ErrInvalidRef is returned for a Ref with a zero/invalid ID or digest.
var ErrInvalidRef = errors.New("contracts: invalid ref")

// Ref identifies an owner-scoped immutable artifact row (PA-17), never raw
// bytes. ID is the artifact row ID (not a global digest). Digest and Labels
// are hints that must be verified against the authoritative row before any
// sink (see ArtifactResolver); a Ref alone is never proof of access.
type Ref struct {
	ID     UUID          `json:"id"`
	Digest Digest        `json:"digest"`
	Labels LabelEnvelope `json:"labels"`
}

// Validate rejects a zero/invalid ID, zero digest or invalid labels.
func (r Ref) Validate() error {
	if r.ID.Validate() != nil || r.Digest.Validate() != nil {
		return ErrInvalidRef
	}
	if err := r.Labels.Validate(); err != nil {
		return err
	}
	return nil
}

// SameIdentity reports whether r and o name the same artifact with the same
// digest and semantically equal labels.
func (r Ref) SameIdentity(o Ref) bool {
	return r.ID == o.ID && r.Digest == o.Digest && r.Labels.Equal(o.Labels)
}
