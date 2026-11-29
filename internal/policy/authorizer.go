package policy

import (
	"context"
	"errors"
	"time"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// Reason codes returned in contracts.Decision.ReasonCode. They are safe
// metadata (PA-01 policy_decisions) and contain no payload.
const (
	ReasonAllowed                 = "allowed"
	ReasonAskRequired             = "ask_required"
	ReasonContextDone             = "context_done"
	ReasonAuthInvalid             = "auth_invalid"
	ReasonRoleNotPermitted        = "role_not_permitted"
	ReasonScopeEmpty              = "scope_empty"
	ReasonOwnerMismatch           = "owner_mismatch"
	ReasonScopeExpired            = "scope_expired"
	ReasonRunInvalid              = "run_invalid"
	ReasonCapabilityInvalid       = "capability_invalid"
	ReasonCapabilityOutOfScope    = "capability_out_of_scope"
	ReasonTargetInvalid           = "target_invalid"
	ReasonResourceOutOfScope      = "resource_out_of_scope"
	ReasonFenceInvalid            = "fence_invalid"
	ReasonFenceUnavailable        = "fence_unavailable"
	ReasonHalted                  = "halted"
	ReasonFenceStale              = "fence_stale"
	ReasonPolicyUnavailable       = "policy_unavailable"
	ReasonPolicyRevisionStale     = "policy_revision_stale"
	ReasonInputRefInvalid         = "input_ref_invalid"
	ReasonInputRefUnknown         = "input_ref_unknown"
	ReasonLabelInvalid            = "label_invalid"
	ReasonNoMatchingRule          = "no_matching_rule"
	ReasonRuleInvalid             = "rule_invalid"
	ReasonRuleDeny                = "rule_deny"
	ReasonGateDisabled            = "gate_disabled"
	ReasonMutationDisabled        = "mutation_disabled"
	ReasonConfidentialityExceeded = "confidentiality_exceeded"
	ReasonResidencyLocalOnly      = "residency_local_only"
)

// Rule is one entry of an active owner policy revision. Rules match a
// capability and an exact Target (struct equality; no wildcards). A request
// with no matching rule is denied.
type Rule struct {
	CapabilityID contracts.UUID
	Target       contracts.Target
	Effect       contracts.Effect
	// Gate, if set, must verify via GateVerifier for the current build.
	Gate string
	// Mutating rules additionally require SystemState.MutationEnabled.
	Mutating bool
	// MaxConfidentiality is the highest joined input confidentiality the
	// target may receive. Required.
	MaxConfidentiality contracts.Confidentiality
	// AllowLocalOnly permits local_only inputs (only for verified local sinks).
	AllowLocalOnly bool
}

// Snapshot is the active policy revision for one owner.
type Snapshot struct {
	OwnerID  contracts.UUID
	Revision int64
	Rules    []Rule
}

// PolicySource returns the active policy revision of an owner (PA-01
// policy_revisions; the DB-backed implementation arrives with W0-01c+).
// An error means the current policy is unavailable and the authorizer denies.
type PolicySource interface {
	Active(ctx context.Context, ownerID contracts.UUID) (Snapshot, error)
}

// Config holds the injected dependencies of ReferenceAuthorizer. All are
// required.
type Config struct {
	Policies  PolicySource
	Fence     contracts.FenceReader
	Artifacts contracts.ArtifactResolver
	Gates     contracts.GateVerifier
	// Build is the running build identity gate evidence is checked against.
	Build contracts.BuildIdentity
	// Now returns the current time; defaults to time.Now.
	Now func() time.Time
}

// ReferenceAuthorizer is the deny-first PA-01 Authorizer. Decide returns
// EffectAllow or EffectAsk only when every check below passes, in order:
//
//  1. context live; AuthContext valid; principal role is owner
//     (emergency_halt may only halt, through PA-20, never via Decide);
//  2. scope non-empty, owned by the authenticated owner, not expired;
//  3. RunID and CapabilityID valid, capability in scope;
//  4. Target in normal form; ResourceID (if any) in scope;
//  5. fence: system state readable, not halted, presented fence current;
//  6. policy: active revision readable for the authenticated owner and
//     equal to the presented PolicyRevision;
//  7. every input Ref valid and resolved by the owner-scoped artifact
//     resolver; labels of the resolved refs join without error;
//  8. at least one rule matches (capability, exact target); each matching
//     rule's gate verifies, mutation is enabled for mutating rules, joined
//     confidentiality/residency are within the rule;
//  9. effects of all matching rules combined with CombineEffects.
//
// Authority is derived only from the AuthContext that the trusted caller
// passes and from server state (fence, policy, artifacts); nothing in the
// input can widen it (INV-01, PA-01-A02). Infrastructure failures (policy,
// fence) return a deny decision together with an UNAVAILABLE DomainError.
type ReferenceAuthorizer struct {
	cfg Config
}

var _ contracts.Authorizer = (*ReferenceAuthorizer)(nil)

// ErrMissingDependency is returned by NewReferenceAuthorizer.
var ErrMissingDependency = errors.New("policy: missing authorizer dependency")

// NewReferenceAuthorizer validates cfg and wraps Gates with GuardGates.
func NewReferenceAuthorizer(cfg Config) (*ReferenceAuthorizer, error) {
	if cfg.Policies == nil || cfg.Fence == nil || cfg.Artifacts == nil || cfg.Gates == nil {
		return nil, ErrMissingDependency
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Gates = GuardGates(cfg.Gates)
	return &ReferenceAuthorizer{cfg: cfg}, nil
}

func deny(reason string, rev int64) contracts.Decision {
	return contracts.Decision{Effect: contracts.EffectDeny, ReasonCode: reason, Revision: rev}
}

var (
	errPolicyUnavailable = contracts.NewError(contracts.CodeUnavailable, "policy unavailable")
	errFenceUnavailable  = contracts.NewError(contracts.CodeUnavailable, "system state unavailable")
)

// Decide implements contracts.Authorizer.
func (a *ReferenceAuthorizer) Decide(ctx context.Context, in contracts.PolicyInput) (contracts.Decision, error) {
	if a == nil {
		return deny(ReasonPolicyUnavailable, 0), errPolicyUnavailable
	}
	if err := ctx.Err(); err != nil {
		return deny(ReasonContextDone, 0), err
	}
	// 1. Verified principal.
	if in.Auth.Validate() != nil {
		return deny(ReasonAuthInvalid, 0), nil
	}
	if in.Auth.Principal.Role != contracts.RoleOwner {
		return deny(ReasonRoleNotPermitted, 0), nil
	}
	owner := in.Auth.Principal.OwnerID
	// 2. Scope.
	if in.Scope.IsEmpty() {
		return deny(ReasonScopeEmpty, 0), nil
	}
	if in.Scope.OwnerID != owner {
		return deny(ReasonOwnerMismatch, 0), nil
	}
	if in.Scope.ExpiredAt(a.cfg.Now()) {
		return deny(ReasonScopeExpired, 0), nil
	}
	// 3. Run and capability.
	if in.RunID.Validate() != nil {
		return deny(ReasonRunInvalid, 0), nil
	}
	if in.CapabilityID.Validate() != nil {
		return deny(ReasonCapabilityInvalid, 0), nil
	}
	if !in.Scope.HasCapability(in.CapabilityID) {
		return deny(ReasonCapabilityOutOfScope, 0), nil
	}
	// 4. Target.
	if in.Target.Validate() != nil {
		return deny(ReasonTargetInvalid, 0), nil
	}
	if in.Target.ResourceID != "" && !in.Scope.HasResource(in.Target.ResourceID) {
		return deny(ReasonResourceOutOfScope, 0), nil
	}
	// 5. Fence.
	if in.Fence.Validate() != nil {
		return deny(ReasonFenceInvalid, 0), nil
	}
	state, err := a.cfg.Fence.Current(ctx)
	if err != nil || state.Validate() != nil {
		return deny(ReasonFenceUnavailable, 0), errFenceUnavailable
	}
	if state.Halted {
		return deny(ReasonHalted, 0), nil
	}
	if in.Fence.StaleAgainst(state.Fence()) {
		return deny(ReasonFenceStale, 0), nil
	}
	// 6. Policy.
	snap, err := a.cfg.Policies.Active(ctx, owner)
	if err != nil || snap.OwnerID != owner || snap.Revision < 1 {
		return deny(ReasonPolicyUnavailable, 0), errPolicyUnavailable
	}
	rev := snap.Revision
	if in.PolicyRevision != rev {
		return deny(ReasonPolicyRevisionStale, rev), nil
	}
	// 7. Inputs.
	var joined *contracts.LabelEnvelope
	if len(in.Input) > 0 {
		labels := make([]contracts.LabelEnvelope, 0, len(in.Input))
		for _, ref := range in.Input {
			if ref.Validate() != nil {
				return deny(ReasonInputRefInvalid, rev), nil
			}
			stored, err := a.cfg.Artifacts.Resolve(ctx, in.Auth, ref)
			if err != nil || stored.Validate() != nil || !stored.SameIdentity(ref) {
				return deny(ReasonInputRefUnknown, rev), nil
			}
			labels = append(labels, stored.Labels)
		}
		j, err := contracts.Join(labels...)
		if err != nil {
			return deny(ReasonLabelInvalid, rev), nil
		}
		joined = &j
	}
	// 8. Rules.
	var effects []contracts.Effect
	for _, r := range snap.Rules {
		if r.CapabilityID != in.CapabilityID || r.Target != in.Target {
			continue
		}
		if !r.Effect.Valid() || !r.MaxConfidentiality.Valid() {
			return deny(ReasonRuleInvalid, rev), nil
		}
		if r.Effect == contracts.EffectDeny {
			return deny(ReasonRuleDeny, rev), nil
		}
		if r.Gate != "" {
			if err := a.cfg.Gates.Verify(ctx, r.Gate, a.cfg.Build); err != nil {
				return deny(ReasonGateDisabled, rev), nil
			}
		}
		if r.Mutating && !state.MutationEnabled {
			return deny(ReasonMutationDisabled, rev), nil
		}
		if joined != nil {
			if joined.Confidentiality.Rank() > r.MaxConfidentiality.Rank() {
				return deny(ReasonConfidentialityExceeded, rev), nil
			}
			if joined.Residency == contracts.ResidencyLocalOnly && !r.AllowLocalOnly {
				return deny(ReasonResidencyLocalOnly, rev), nil
			}
		}
		effects = append(effects, r.Effect)
	}
	if len(effects) == 0 {
		return deny(ReasonNoMatchingRule, rev), nil
	}
	// 9. Combine.
	switch CombineEffects(effects...) {
	case contracts.EffectAllow:
		return contracts.Decision{Effect: contracts.EffectAllow, ReasonCode: ReasonAllowed, Revision: rev}, nil
	case contracts.EffectAsk:
		return contracts.Decision{Effect: contracts.EffectAsk, ReasonCode: ReasonAskRequired, Revision: rev}, nil
	default:
		return deny(ReasonRuleDeny, rev), nil
	}
}
