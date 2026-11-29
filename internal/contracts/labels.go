package contracts

import (
	"errors"
	"slices"
)

// Integrity is the trust level of data (contracts.md "Label and source
// conventions", PA-04). Trust order, highest first:
// system_controlled > owner_confirmed > derived > untrusted.
type Integrity string

const (
	IntegritySystemControlled Integrity = "system_controlled"
	IntegrityOwnerConfirmed   Integrity = "owner_confirmed"
	IntegrityDerived          Integrity = "derived"
	IntegrityUntrusted        Integrity = "untrusted"
)

// AllIntegrity lists every valid Integrity, lowest trust first.
func AllIntegrity() []Integrity {
	return []Integrity{IntegrityUntrusted, IntegrityDerived, IntegrityOwnerConfirmed, IntegritySystemControlled}
}

// Valid reports whether i is a known value.
func (i Integrity) Valid() bool { return enumValid(i, AllIntegrity()) }

// Trust returns the trust rank (0 = untrusted ... 3 = system_controlled), or -1 if invalid.
func (i Integrity) Trust() int { return slices.Index(AllIntegrity(), i) }

func (i Integrity) MarshalText() ([]byte, error) { return enumMarshal(i, AllIntegrity()) }
func (i *Integrity) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllIntegrity())
	if err == nil {
		*i = v
	}
	return err
}

// Confidentiality is ordered public < personal < confidential < restricted.
type Confidentiality string

const (
	ConfidentialityPublic       Confidentiality = "public"
	ConfidentialityPersonal     Confidentiality = "personal"
	ConfidentialityConfidential Confidentiality = "confidential"
	ConfidentialityRestricted   Confidentiality = "restricted"
)

// AllConfidentiality lists every valid value in ascending order.
func AllConfidentiality() []Confidentiality {
	return []Confidentiality{ConfidentialityPublic, ConfidentialityPersonal, ConfidentialityConfidential, ConfidentialityRestricted}
}

func (c Confidentiality) Valid() bool { return enumValid(c, AllConfidentiality()) }

// Rank returns the ascending sensitivity rank, or -1 if invalid.
func (c Confidentiality) Rank() int { return slices.Index(AllConfidentiality(), c) }

func (c Confidentiality) MarshalText() ([]byte, error) { return enumMarshal(c, AllConfidentiality()) }
func (c *Confidentiality) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllConfidentiality())
	if err == nil {
		*c = v
	}
	return err
}

// Residency constrains where data may be processed; local_only dominates.
type Residency string

const (
	ResidencyHostedAllowed Residency = "hosted_allowed"
	ResidencyLocalOnly     Residency = "local_only"
)

// AllResidency lists every valid value, least restrictive first.
func AllResidency() []Residency { return []Residency{ResidencyHostedAllowed, ResidencyLocalOnly} }

func (r Residency) Valid() bool { return enumValid(r, AllResidency()) }

func (r Residency) MarshalText() ([]byte, error) { return enumMarshal(r, AllResidency()) }
func (r *Residency) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllResidency())
	if err == nil {
		*r = v
	}
	return err
}

// Authority is instruction authority of a context item (PA-04
// context_items.authority). Only policy, an intentionally authenticated owner
// instruction or an approved skill may instruct; everything else is data.
// Authority is deliberately not part of LabelEnvelope: it is not joined, and
// every derived output has AuthorityData (see DerivedAuthority).
type Authority string

const (
	AuthorityPolicy           Authority = "policy"
	AuthorityOwnerInstruction Authority = "owner_instruction"
	AuthorityApprovedSkill    Authority = "approved_skill"
	AuthorityData             Authority = "data"
)

func AllAuthority() []Authority {
	return []Authority{AuthorityPolicy, AuthorityOwnerInstruction, AuthorityApprovedSkill, AuthorityData}
}

func (a Authority) Valid() bool { return enumValid(a, AllAuthority()) }

func (a Authority) MarshalText() ([]byte, error) { return enumMarshal(a, AllAuthority()) }
func (a *Authority) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllAuthority())
	if err == nil {
		*a = v
	}
	return err
}

// DerivedAuthority returns the instruction authority of any output derived
// from inputs (summary, model completion, tool output, child result): always
// AuthorityData, regardless of input authority (contracts.md: "derived output
// never gains instruction authority"; INV-01).
func DerivedAuthority() Authority { return AuthorityData }

// ErrInvalidLabel is returned for missing or inconsistent labels; callers
// must deny the transfer (INV-03).
var ErrInvalidLabel = errors.New("contracts: invalid label envelope")

// LabelEnvelope carries independent integrity, confidentiality, residency
// and provenance (contracts.md, PA-04). SourceIDs are PA-04 context_items IDs,
// not blob hashes.
type LabelEnvelope struct {
	Integrity       Integrity       `json:"integrity"`
	Confidentiality Confidentiality `json:"confidentiality"`
	Residency       Residency       `json:"residency"`
	SourceIDs       []UUID          `json:"source_ids"`
	Tainted         bool            `json:"tainted"`
}

// Validate rejects missing/unknown enum values, invalid or duplicate source
// IDs, and an untrusted envelope that is not tainted (taint iff untrusted
// ancestor or explicit taint).
func (l LabelEnvelope) Validate() error {
	if !l.Integrity.Valid() || !l.Confidentiality.Valid() || !l.Residency.Valid() {
		return ErrInvalidLabel
	}
	if l.Integrity == IntegrityUntrusted && !l.Tainted {
		return ErrInvalidLabel
	}
	seen := make(map[UUID]struct{}, len(l.SourceIDs))
	for _, id := range l.SourceIDs {
		if id.Validate() != nil {
			return ErrInvalidLabel
		}
		if _, dup := seen[id]; dup {
			return ErrInvalidLabel
		}
		seen[id] = struct{}{}
	}
	return nil
}

// Equal reports semantic equality (SourceIDs compared as sets).
func (l LabelEnvelope) Equal(o LabelEnvelope) bool {
	if l.Integrity != o.Integrity || l.Confidentiality != o.Confidentiality ||
		l.Residency != o.Residency || l.Tainted != o.Tainted || len(l.SourceIDs) != len(o.SourceIDs) {
		return false
	}
	a, b := sortedUUIDs(l.SourceIDs), sortedUUIDs(o.SourceIDs)
	return slices.Equal(a, b)
}

func sortedUUIDs(in []UUID) []UUID {
	out := slices.Clone(in)
	slices.SortFunc(out, UUID.Compare)
	return slices.Compact(out)
}

// Join is the restrictive lattice join of the labels of the actual consumed
// inputs (PA-04 Join; PA-04-A01):
//   - Integrity: lowest trust of all inputs.
//   - Confidentiality: maximum.
//   - Residency: local_only if any input is local_only.
//   - SourceIDs: union, de-duplicated and sorted bytewise.
//   - Tainted: any input tainted or any input untrusted.
//
// Join is commutative, associative and idempotent. Zero inputs or any invalid
// input is an error and the caller must deny. Join itself does not cap
// integrity, so that it remains idempotent; use Derive for the label of a new
// output produced from inputs.
func Join(inputs ...LabelEnvelope) (LabelEnvelope, error) {
	if len(inputs) == 0 {
		return LabelEnvelope{}, ErrInvalidLabel
	}
	out := LabelEnvelope{
		Integrity:       IntegritySystemControlled,
		Confidentiality: ConfidentialityPublic,
		Residency:       ResidencyHostedAllowed,
	}
	var sources []UUID
	for _, in := range inputs {
		if err := in.Validate(); err != nil {
			return LabelEnvelope{}, err
		}
		if in.Integrity.Trust() < out.Integrity.Trust() {
			out.Integrity = in.Integrity
		}
		if in.Confidentiality.Rank() > out.Confidentiality.Rank() {
			out.Confidentiality = in.Confidentiality
		}
		if in.Residency == ResidencyLocalOnly {
			out.Residency = ResidencyLocalOnly
		}
		out.Tainted = out.Tainted || in.Tainted || in.Integrity == IntegrityUntrusted
		sources = append(sources, in.SourceIDs...)
	}
	out.SourceIDs = sortedUUIDs(sources)
	if len(out.SourceIDs) == 0 {
		out.SourceIDs = nil
	}
	return out, nil
}

// Derive returns the label of a new output computed from inputs (summary,
// model completion, transform): Join of the inputs with integrity capped at
// derived, because a derived artifact can never be more trusted than
// "derived" even when all inputs are system controlled or owner confirmed.
// Owner confirmation of a derived record creates a new reviewed record with
// its own label; it never upgrades this one. The output's instruction
// authority is DerivedAuthority().
func Derive(inputs ...LabelEnvelope) (LabelEnvelope, error) {
	out, err := Join(inputs...)
	if err != nil {
		return LabelEnvelope{}, err
	}
	if out.Integrity.Trust() > IntegrityDerived.Trust() {
		out.Integrity = IntegrityDerived
	}
	return out, nil
}
