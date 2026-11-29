package capabilities

import (
	"errors"

	"github.com/dipjyotimetia/personal-agent-os/internal/canonical"
	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// SideEffect is the locally approved effect class (capability_manifests CHECK).
type SideEffect string

const (
	EffectRead          SideEffect = "read"
	EffectScratch       SideEffect = "scratch"
	EffectPrivateRead   SideEffect = "private_read"
	EffectExternalWrite SideEffect = "external_write"
	EffectDestructive   SideEffect = "destructive"
	EffectCredential    SideEffect = "credential"
	EffectConfig        SideEffect = "config"
)

// IsMutation reports whether the effect class mutates or discloses beyond
// the local read/scratch domain (requires an approval floor).
func (s SideEffect) IsMutation() bool {
	return s != EffectRead && s != EffectScratch && s != EffectPrivateRead
}

func (s SideEffect) valid() bool {
	switch s {
	case EffectRead, EffectScratch, EffectPrivateRead, EffectExternalWrite, EffectDestructive, EffectCredential, EffectConfig:
		return true
	}
	return false
}

// RetryClass: provider_idempotent is deliberately absent (retry disabled,
// PA-06 "off by default").
type RetryClass string

const (
	RetryNone     RetryClass = "none"
	RetrySafeRead RetryClass = "safe_read"
)

// ApprovalFloor is the minimum authorization a capability needs.
type ApprovalFloor string

const (
	FloorNone          ApprovalFloor = "none"
	FloorExactApproval ApprovalFloor = "exact_approval"
	FloorWebAuthnUV    ApprovalFloor = "webauthn_uv"
)

// Limits bounds input and result sizes.
type Limits struct {
	MaxInputBytes  int `json:"max_input_bytes"`
	MaxResultBytes int `json:"max_result_bytes"`
}

// Definition is a locally reviewed capability definition compiled into the
// binary (the "reviewed semantics"). Registering it creates a manifest row.
type Definition struct {
	Operation      string
	SideEffect     SideEffect
	RetryClass     RetryClass
	ApprovalFloor  ApprovalFloor
	Targets        []contracts.Target
	Input, Result  Schema
	Limits         Limits
	AdapterVersion string
}

// ErrInvalidDefinition is returned for an unsafe or malformed definition.
var ErrInvalidDefinition = errors.New("capabilities: invalid definition")

// Validate mirrors the capability_manifests CHECKs plus Go-side normal forms.
func (d Definition) Validate() error {
	if !validOperation(d.Operation) || !d.SideEffect.valid() || len(d.Targets) == 0 || len(d.Targets) > 16 ||
		d.Input.Validate() != nil || d.Result.Validate() != nil || !validAdapterVersion(d.AdapterVersion) {
		return ErrInvalidDefinition
	}
	if d.RetryClass != RetryNone && d.RetryClass != RetrySafeRead {
		return ErrInvalidDefinition
	}
	if d.ApprovalFloor != FloorNone && d.ApprovalFloor != FloorExactApproval && d.ApprovalFloor != FloorWebAuthnUV {
		return ErrInvalidDefinition
	}
	if d.SideEffect.IsMutation() && d.ApprovalFloor == FloorNone {
		return ErrInvalidDefinition
	}
	if (d.SideEffect == EffectDestructive || d.SideEffect == EffectCredential || d.SideEffect == EffectConfig) &&
		d.ApprovalFloor != FloorWebAuthnUV {
		return ErrInvalidDefinition
	}
	if d.RetryClass == RetrySafeRead && d.SideEffect.IsMutation() {
		return ErrInvalidDefinition
	}
	if d.Limits.MaxInputBytes < 2 || d.Limits.MaxInputBytes > d.Input.MaxBytes ||
		d.Limits.MaxResultBytes < 2 || d.Limits.MaxResultBytes > d.Result.MaxBytes {
		return ErrInvalidDefinition
	}
	seen := map[contracts.Target]bool{}
	for _, t := range d.Targets {
		if t.Validate() != nil || t.Operation != d.Operation || seen[t] {
			return ErrInvalidDefinition
		}
		seen[t] = true
	}
	return nil
}

func validOperation(op string) bool {
	if op == "" || len(op) > 63 || op[0] < 'a' || op[0] > 'z' {
		return false
	}
	for i := 0; i < len(op); i++ {
		c := op[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func validAdapterVersion(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (i > 0 && (c == '.' || c == '_' || c == '-'))) {
			return false
		}
	}
	return true
}

// Catalog is the set of locally reviewed definitions keyed by operation.
type Catalog map[string]Definition

// MockTargetOrigin is the synthetic origin of the G0 mock external service.
// It is never resolved: the mock adapter maps it to an in-process loopback
// test server (no external network).
const MockTargetOrigin = "https://effects.mock.example"

// Mock operations (synthetic, G0 only).
const (
	OpMockNotesAppend = "mock.notes.append"
	OpMockNotesRead   = "mock.notes.read"
)

// MockCatalog returns the synthetic G0 capability definitions. There is no
// real connector: the targets point at the independent mock effect service.
func MockCatalog() Catalog {
	result := Schema{MaxBytes: 1024, Fields: []Field{
		{Name: "receipt_id", Type: FieldString, Required: true, MaxLen: 64},
		{Name: "status", Type: FieldString, Required: true, MaxLen: 16},
	}}
	return Catalog{
		OpMockNotesAppend: {
			Operation: OpMockNotesAppend, SideEffect: EffectExternalWrite, RetryClass: RetryNone,
			ApprovalFloor: FloorExactApproval,
			Targets:       []contracts.Target{{Origin: MockTargetOrigin, Path: "/v1/notes", Method: "POST", Operation: OpMockNotesAppend}},
			Input: Schema{MaxBytes: 2048, Fields: []Field{
				{Name: "note", Type: FieldString, Required: true, MaxLen: 280},
				{Name: "tag", Type: FieldString, MaxLen: 32},
				{Name: "priority", Type: FieldInteger, Min: 0, Max: 5},
			}},
			Result: result, Limits: Limits{MaxInputBytes: 2048, MaxResultBytes: 1024}, AdapterVersion: "effecttest.v1",
		},
		OpMockNotesRead: {
			Operation: OpMockNotesRead, SideEffect: EffectRead, RetryClass: RetrySafeRead, ApprovalFloor: FloorNone,
			Targets: []contracts.Target{{Origin: MockTargetOrigin, Path: "/v1/notes", Method: "GET", Operation: OpMockNotesRead}},
			Input:   Schema{MaxBytes: 256, Fields: []Field{{Name: "limit", Type: FieldInteger, Required: true, Min: 1, Max: 10}}},
			Result:  result, Limits: Limits{MaxInputBytes: 256, MaxResultBytes: 1024}, AdapterVersion: "effecttest.v1",
		},
	}
}

// Manifest is a registered manifest revision (capability_manifests row).
type Manifest struct {
	ID              contracts.UUID
	OwnerID         contracts.UUID
	Version         int64
	Operation       string
	InputSchemaRef  contracts.UUID
	ResultSchemaRef contracts.UUID
	SchemaDigest    contracts.Digest
	ManifestDigest  contracts.Digest
	AccountID       *contracts.UUID
	SideEffect      SideEffect
	RetryClass      RetryClass
	ApprovalFloor   ApprovalFloor
	Targets         []contracts.Target
	Limits          Limits
	AdapterVersion  string
	Enabled         bool
}

// ComputeDigest returns the canonical digest of every reviewed field of m
// (everything except Enabled and ManifestDigest itself).
func (m Manifest) ComputeDigest() (contracts.Digest, error) {
	targets := make([]any, 0, len(m.Targets))
	for _, t := range m.Targets {
		targets = append(targets, map[string]any{"origin": t.Origin, "path": t.Path, "method": t.Method,
			"operation": t.Operation, "resource_id": t.ResourceID})
	}
	var account any
	if m.AccountID != nil {
		account = m.AccountID.String()
	}
	b, err := canonical.Marshal(map[string]any{
		"v": int64(canonical.Version), "kind": "capability_manifest",
		"id": m.ID.String(), "owner_id": m.OwnerID.String(), "version": m.Version, "operation": m.Operation,
		"input_schema_ref": m.InputSchemaRef.String(), "result_schema_ref": m.ResultSchemaRef.String(),
		"schema_digest": m.SchemaDigest.String(), "account_id": account, "side_effect": string(m.SideEffect),
		"retry_class": string(m.RetryClass), "approval_floor": string(m.ApprovalFloor), "allowed_targets": targets,
		"limits":          map[string]any{"max_input_bytes": int64(m.Limits.MaxInputBytes), "max_result_bytes": int64(m.Limits.MaxResultBytes)},
		"adapter_version": m.AdapterVersion,
	})
	if err != nil {
		return contracts.Digest{}, ErrInvalidDefinition
	}
	return contracts.SHA256(b), nil
}

// HasTarget reports exact membership (no wildcard/prefix semantics).
func (m Manifest) HasTarget(t contracts.Target) bool {
	for _, x := range m.Targets {
		if x == t {
			return true
		}
	}
	return false
}

// matchesDefinition reports whether the registered row still equals the
// locally reviewed definition (drift check).
func (m Manifest) matchesDefinition(d Definition) bool {
	sd, err := SchemaDigest(d.Input, d.Result)
	if err != nil || sd != m.SchemaDigest || m.Operation != d.Operation || m.SideEffect != d.SideEffect ||
		m.RetryClass != d.RetryClass || m.ApprovalFloor != d.ApprovalFloor || m.Limits != d.Limits ||
		m.AdapterVersion != d.AdapterVersion || len(m.Targets) != len(d.Targets) {
		return false
	}
	for i := range m.Targets {
		if m.Targets[i] != d.Targets[i] {
			return false
		}
	}
	return true
}
