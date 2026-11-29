package policy

import (
	"context"
	"errors"

	"github.com/dipjyotimetia/personal-agent-os/internal/contracts"
)

// GuardGates wraps a GateVerifier so that the permanently disabled gates
// (contracts.PermanentlyDisabledGates) and empty gate keys are rejected
// before the inner verifier is consulted, and a nil inner verifier rejects
// everything. This makes the PA-01 permanent exclusions independent of any
// verifier implementation, including test fakes ("No mock may enable live
// gates").
func GuardGates(inner contracts.GateVerifier) contracts.GateVerifier {
	return guardedGates{inner: inner}
}

type guardedGates struct{ inner contracts.GateVerifier }

func (g guardedGates) Verify(ctx context.Context, gate string, build contracts.BuildIdentity) error {
	if gate == "" || contracts.IsPermanentlyDisabledGate(gate) || g.inner == nil {
		return contracts.ErrGateDisabled
	}
	if err := build.Validate(); err != nil {
		return errors.Join(contracts.ErrGateDisabled, err)
	}
	if err := g.inner.Verify(ctx, gate, build); err != nil {
		if !errors.Is(err, contracts.ErrGateDisabled) {
			return errors.Join(contracts.ErrGateDisabled, err)
		}
		return err
	}
	return nil
}
