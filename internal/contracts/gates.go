package contracts

import (
	"errors"
	"slices"
)

// Feature gate keys that are permanently false in this release (PA-01
// feature_gates; ADR-009; contracts.md "Payment/bank/employer/
// password-manager bulk disabled. No public sharing in initial release").
// No owner policy, evidence or build can enable them; a new ADR and threat
// model are required to change this list.
const (
	GatePayment             = "payment"
	GateBank                = "bank"
	GateEmployer            = "employer"
	GatePasswordManagerBulk = "password_manager_bulk"
	GatePublicSharing       = "public_sharing"
)

// PermanentlyDisabledGates returns the permanently-false gate keys.
func PermanentlyDisabledGates() []string {
	return []string{GatePayment, GateBank, GateEmployer, GatePasswordManagerBulk, GatePublicSharing}
}

// IsPermanentlyDisabledGate reports whether key is in the permanent-deny set.
func IsPermanentlyDisabledGate(key string) bool {
	return slices.Contains(PermanentlyDisabledGates(), key)
}

// ErrGateDisabled is returned by GateVerifier implementations when a gate is
// disabled, permanently disabled, unknown or has stale/missing evidence.
var ErrGateDisabled = errors.New("contracts: feature gate disabled")

// ErrInvalidBuild is returned for an incomplete BuildIdentity.
var ErrInvalidBuild = errors.New("contracts: invalid build identity")

// BuildIdentity is the exact source/image/config/schema/policy identity that
// gate evidence is bound to (PA-01 feature_gates; PA-19). Gate evidence
// expires when any component changes ("Gate evidence expires when relevant
// implementation or policy changes").
type BuildIdentity struct {
	SourceRevision string `json:"source_revision"` // VCS commit ID
	ImageDigest    Digest `json:"image_digest"`
	ConfigDigest   Digest `json:"config_digest"`
	SchemaVersion  int64  `json:"schema_version"`
	PolicyRevision int64  `json:"policy_revision"`
}

// Validate requires every component.
func (b BuildIdentity) Validate() error {
	if b.SourceRevision == "" || b.ImageDigest.Validate() != nil || b.ConfigDigest.Validate() != nil ||
		b.SchemaVersion < 1 || b.PolicyRevision < 1 {
		return ErrInvalidBuild
	}
	return nil
}
