// Package policy implements PA-01 deny-first authorization over the shared
// ports in internal/contracts. It depends only on the standard library and
// internal/contracts (enforced by internal/archtest).
package policy

import "github.com/dipjyotimetia/personal-agent-os/internal/contracts"

// CombineEffects returns the most restrictive effect: deny > ask > allow
// (PA-01 "Decision deny > ask > allow"). No effects, or any unknown effect,
// yields deny.
func CombineEffects(effects ...contracts.Effect) contracts.Effect {
	if len(effects) == 0 {
		return contracts.EffectDeny
	}
	out := contracts.EffectAllow
	for _, e := range effects {
		switch e {
		case contracts.EffectDeny:
			return contracts.EffectDeny
		case contracts.EffectAsk:
			out = contracts.EffectAsk
		case contracts.EffectAllow:
		default:
			return contracts.EffectDeny
		}
	}
	return out
}
