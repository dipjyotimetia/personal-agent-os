package contracts

import (
	"context"
	"errors"
)

// Effect is a policy decision effect; deny dominates ask dominates allow
// (contracts.md, PA-01). The combining function lives in internal/policy.
type Effect string

const (
	EffectDeny  Effect = "deny"
	EffectAsk   Effect = "ask"
	EffectAllow Effect = "allow"
)

// AllEffects lists every valid Effect, most restrictive first.
func AllEffects() []Effect { return []Effect{EffectDeny, EffectAsk, EffectAllow} }

func (e Effect) Valid() bool                  { return enumValid(e, AllEffects()) }
func (e Effect) MarshalText() ([]byte, error) { return enumMarshal(e, AllEffects()) }
func (e *Effect) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllEffects())
	if err == nil {
		*e = v
	}
	return err
}

// ErrInvalidPolicyInput is returned for a malformed PolicyInput.
var ErrInvalidPolicyInput = errors.New("contracts: invalid policy input")

// PolicyInput is the request to an Authorizer (PA-01). Every field must be
// assembled by trusted code: Auth from verified middleware, Scope/Fence/
// CapabilityID from the DB lease and system state, Input refs from the
// artifact store. None of it may be decoded from model or tool output.
type PolicyInput struct {
	Auth           AuthContext `json:"auth"`
	Scope          Scope       `json:"scope"`
	RunID          UUID        `json:"run_id"`
	CapabilityID   UUID        `json:"capability_id"`
	Target         Target      `json:"target"`
	Input          []Ref       `json:"input"`
	Fence          Fence       `json:"fence"`
	PolicyRevision int64       `json:"policy_revision"`
}

// Validate checks structure only; it is not an authorization decision.
func (p PolicyInput) Validate() error {
	if p.Auth.Validate() != nil || p.Scope.Validate() != nil || p.RunID.Validate() != nil ||
		p.CapabilityID.Validate() != nil || p.Target.Validate() != nil || p.Fence.Validate() != nil ||
		p.PolicyRevision < 1 {
		return ErrInvalidPolicyInput
	}
	for _, r := range p.Input {
		if r.Validate() != nil {
			return ErrInvalidPolicyInput
		}
	}
	return nil
}

// Decision is the result of an Authorizer. Revision is the policy revision
// the decision was made under. Only Effect == EffectAllow permits dispatch.
type Decision struct {
	Effect     Effect `json:"effect"`
	ReasonCode string `json:"reason_code"`
	Revision   int64  `json:"revision"`
}

// Allowed reports whether d permits dispatch: an exact, valid allow.
func (d Decision) Allowed() bool { return d.Effect == EffectAllow }

// Authorizer decides a PolicyInput (PA-01). Implementations are deny-first:
// any error, unavailable policy or incomplete input yields EffectDeny.
// Callers MUST treat a non-nil error, or any Effect other than EffectAllow,
// as "no dispatch".
type Authorizer interface {
	Decide(ctx context.Context, input PolicyInput) (Decision, error)
}

// GateVerifier verifies that a feature gate is enabled with current evidence
// bound to build (PA-01). Returns nil only for an enabled gate whose evidence
// matches build exactly; otherwise an error wrapping ErrGateDisabled.
// Implementations MUST reject PermanentlyDisabledGates unconditionally.
type GateVerifier interface {
	Verify(ctx context.Context, gate string, build BuildIdentity) error
}

// FenceReader returns the current PA-20 system state (halt/restore fence).
// This is the single shared definition; PA-20 internal/systemstate
// implements it. An error means "state unknown" and callers must fail closed.
type FenceReader interface {
	Current(ctx context.Context) (SystemState, error)
}

// ArtifactResolver is the narrow PA-17 port used before any sink or policy
// decision: it resolves ref within auth's owner and returns the
// authoritative stored Ref. It must fail (NOT_FOUND, without revealing
// cross-owner existence) unless the artifact exists for that owner and its
// stored digest and labels equal the presented hints. The returned Ref, not
// the presented one, is the input to label joins.
type ArtifactResolver interface {
	Resolve(ctx context.Context, auth AuthContext, ref Ref) (Ref, error)
}
